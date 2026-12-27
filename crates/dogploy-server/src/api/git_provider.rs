//! Port of upstream `gitProvider` tRPC router (6 procedures).
//!
//! Security invariants:
//! - Nested provider secrets (`githubPrivateKey`, `githubWebhookSecret`,
//!   `githubClientSecret`, GitLab `secret`/`access_token`/`refresh_token`,
//!   Bitbucket `appPassword`/`apiToken`, Gitea `client_secret`/`access_token`/
//!   `refresh_token`, Azure DevOps `personalAccessToken`) are NEVER selected or
//!   returned by `getAll` or any other procedure.
//! - Organization scoping is enforced on every query and mutation; cross-org
//!   lookups return `NOT_FOUND`.
//! - `accessedGitProviders` RBAC: owners and admins see all org providers;
//!   members see only providers they own, providers shared with the org, or
//!   providers explicitly listed in `member.accessedGitProviders`. Unknown roles
//!   fail closed.
//! - `toggleShare`, `updateRepositoryExclusions`, and `remove` enforce
//!   `require_sensitive_verification`.

use std::collections::HashSet;
use std::sync::Arc;

use dogploy_auth::{is_admin_or_owner, MemberPermissions};
use dogploy_db::PgPool;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};
use crate::api::github;

const MAX_EXCLUDED_REPOSITORIES: usize = 5000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedRepository {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GitProviderIdInput {
    git_provider_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleShareInput {
    git_provider_id: String,
    shared_with_organization: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRepositoryExclusionsInput {
    git_provider_id: String,
    excluded_repositories: Vec<ExcludedRepository>,
}

/// Returns the set of `gitProviderId` values visible to the caller within `org_id`.
pub async fn get_accessible_git_provider_ids(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
) -> Result<HashSet<String>, TrpcError> {
    let rows = sqlx::query(
        r#"
        SELECT "gitProviderId", "userId", "sharedWithOrganization"
        FROM "git_provider"
        WHERE "organizationId" = $1
        "#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(map_db_err)?;

    if is_admin_or_owner(perms) {
        return Ok(rows
            .into_iter()
            .map(|r| r.get::<String, _>("gitProviderId"))
            .collect());
    }

    if perms.role != "member" {
        return Ok(HashSet::new());
    }

    let assigned: HashSet<&str> = perms
        .accessed_git_providers
        .iter()
        .map(String::as_str)
        .collect();

    let mut result = HashSet::new();
    for row in rows {
        let id: String = row.get("gitProviderId");
        let owner_id: String = row.get("userId");
        let shared: bool = row.get("sharedWithOrganization");
        if owner_id == user_id || shared || assigned.contains(id.as_str()) {
            result.insert(id);
        }
    }
    Ok(result)
}

/// Asserts that `provider_id` belongs to `org_id` (else `NOT_FOUND`) and that
/// the caller is entitled to use it (else `FORBIDDEN`).
pub async fn assert_git_provider_access(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    provider_id: &str,
    provider_org_id: &str,
) -> Result<(), TrpcError> {
    if provider_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Git provider not found",
        ));
    }

    let accessible = get_accessible_git_provider_ids(pool, user_id, org_id, perms).await?;
    if !accessible.contains(provider_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this git provider",
        ));
    }

    Ok(())
}

/// Checks whether the caller may manage secrets or repository exclusions for a provider.
/// Only the provider owner or an organization owner/admin is permitted.
pub fn can_manage_provider_secrets(
    user_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    provider_user_id: &str,
    provider_org_id: &str,
) -> bool {
    provider_org_id == org_id && (is_admin_or_owner(perms) || provider_user_id == user_id)
}

/// Parses `excludedRepositories` JSONB into a `Vec<ExcludedRepository>`.
pub fn parse_excluded_repositories(raw: &Value) -> Vec<ExcludedRepository> {
    serde_json::from_value(raw.clone()).unwrap_or_default()
}

fn git_provider_row_to_json(row: &PgRow) -> Value {
    json!({
        "gitProviderId": row.get::<String, _>("gitProviderId"),
        "name": row.get::<String, _>("name"),
        "providerType": row.get::<String, _>("providerType"),
        "createdAt": row.get::<String, _>("createdAt"),
        "organizationId": row.get::<String, _>("organizationId"),
        "userId": row.get::<String, _>("userId"),
        "sharedWithOrganization": row.get::<bool, _>("sharedWithOrganization"),
    })
}

async fn load_provider_for_exclusions(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    git_provider_id: &str,
) -> Result<(String, String, String, Vec<ExcludedRepository>), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "gitProviderId",
            "providerType"::text AS "providerType",
            "organizationId",
            "userId",
            "excludedRepositories"
        FROM "git_provider"
        WHERE "gitProviderId" = $1
        LIMIT 1
        "#,
    )
    .bind(git_provider_id)
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Git Provider not found"))?;

    let provider_org_id: String = row.get("organizationId");
    let provider_user_id: String = row.get("userId");

    if provider_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Git Provider not found",
        ));
    }

    if !can_manage_provider_secrets(user_id, org_id, perms, &provider_user_id, &provider_org_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only the provider owner or an admin can manage exclusions",
        ));
    }

    let excluded_raw: Value = row.get("excludedRepositories");
    let excluded = parse_excluded_repositories(&excluded_raw);

    Ok((
        row.get("gitProviderId"),
        row.get("providerType"),
        provider_org_id,
        excluded,
    ))
}

fn deduplicate_exclusions(items: Vec<ExcludedRepository>) -> Vec<ExcludedRepository> {
    // Mirrors upstream `new Map(items.map(r => [r.id, r])).values()` while
    // preserving first-seen key order and last-seen value.
    let mut order: Vec<String> = Vec::with_capacity(items.len());
    let mut map: std::collections::HashMap<String, ExcludedRepository> =
        std::collections::HashMap::with_capacity(items.len());
    for item in items {
        if !map.contains_key(&item.id) {
            order.push(item.id.clone());
        }
        map.insert(item.id.clone(), item);
    }
    order
        .into_iter()
        .filter_map(|id| map.remove(&id))
        .collect()
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // gitProvider.getAll (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitProvider.getAll", move |_input, ctx| {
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

                // Never select raw secret columns from nested provider tables.
                let rows = sqlx::query(
                    r#"
                    SELECT
                        gp."gitProviderId",
                        gp."name",
                        gp."providerType"::text AS "providerType",
                        gp."createdAt",
                        gp."organizationId",
                        gp."userId",
                        gp."sharedWithOrganization",
                        gh."githubId",
                        gh."githubAppName",
                        gh."githubAppId",
                        gh."githubInstallationId",
                        gh."githubUrl",
                        (
                            gh."githubPrivateKey" IS NOT NULL
                            AND gh."githubPrivateKey" <> ''
                            AND gh."githubAppId" IS NOT NULL
                            AND gh."githubInstallationId" IS NOT NULL
                            AND gh."githubInstallationId" <> ''
                        ) AS "githubIsConfigured",
                        gl."gitlabId",
                        gl."application_id" AS "gitlabApplicationId",
                        gl."gitlabUrl",
                        (
                            gl."access_token" IS NOT NULL
                            AND gl."access_token" <> ''
                            AND gl."refresh_token" IS NOT NULL
                            AND gl."refresh_token" <> ''
                        ) AS "gitlabIsConfigured",
                        bb."bitbucketId",
                        bb."bitbucketUsername",
                        (
                            (
                                bb."apiToken" IS NOT NULL
                                AND bb."apiToken" <> ''
                                AND bb."bitbucketEmail" IS NOT NULL
                                AND bb."bitbucketEmail" <> ''
                            )
                            OR (
                                bb."appPassword" IS NOT NULL
                                AND bb."appPassword" <> ''
                                AND bb."bitbucketUsername" IS NOT NULL
                                AND bb."bitbucketUsername" <> ''
                            )
                        ) AS "bitbucketIsConfigured",
                        (
                            bb."appPassword" IS NOT NULL
                            AND bb."appPassword" <> ''
                            AND (bb."apiToken" IS NULL OR bb."apiToken" = '')
                        ) AS "bitbucketIsDeprecated",
                        gt."giteaId",
                        gt."giteaUrl",
                        gt."client_id" AS "giteaClientId",
                        (
                            gt."access_token" IS NOT NULL
                            AND gt."access_token" <> ''
                            AND gt."refresh_token" IS NOT NULL
                            AND gt."refresh_token" <> ''
                        ) AS "giteaIsConfigured",
                        az."azureDevopsId",
                        az."organizationUrl" AS "azureOrganizationUrl"
                    FROM "git_provider" gp
                    LEFT JOIN "github" gh ON gh."gitProviderId" = gp."gitProviderId"
                    LEFT JOIN "gitlab" gl ON gl."gitProviderId" = gp."gitProviderId"
                    LEFT JOIN "bitbucket" bb ON bb."gitProviderId" = gp."gitProviderId"
                    LEFT JOIN "gitea" gt ON gt."gitProviderId" = gp."gitProviderId"
                    LEFT JOIN "azure_devops" az ON az."gitProviderId" = gp."gitProviderId"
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
                        let user_id: String = r.get("userId");
                        let github_id: Option<String> = r.get("githubId");
                        let gitlab_id: Option<String> = r.get("gitlabId");
                        let bitbucket_id: Option<String> = r.get("bitbucketId");
                        let gitea_id: Option<String> = r.get("giteaId");
                        let azure_id: Option<String> = r.get("azureDevopsId");

                        json!({
                            "gitProviderId": r.get::<String, _>("gitProviderId"),
                            "name": r.get::<String, _>("name"),
                            "providerType": r.get::<String, _>("providerType"),
                            "createdAt": r.get::<String, _>("createdAt"),
                            "organizationId": r.get::<String, _>("organizationId"),
                            "userId": user_id,
                            "sharedWithOrganization": r.get::<bool, _>("sharedWithOrganization"),
                            "isOwner": user_id == session.user_id,
                            "github": github_id.map(|id| json!({
                                "githubId": id,
                                "githubAppName": r.get::<Option<String>, _>("githubAppName"),
                                "githubAppId": r.get::<Option<i32>, _>("githubAppId"),
                                "githubInstallationId": r.get::<Option<String>, _>("githubInstallationId"),
                                "githubUrl": r.get::<String, _>("githubUrl"),
                                "isConfigured": r.get::<Option<bool>, _>("githubIsConfigured").unwrap_or(false),
                            })),
                            "gitlab": gitlab_id.map(|id| json!({
                                "gitlabId": id,
                                "applicationId": r.get::<Option<String>, _>("gitlabApplicationId"),
                                "gitlabUrl": r.get::<String, _>("gitlabUrl"),
                                "isConfigured": r.get::<Option<bool>, _>("gitlabIsConfigured").unwrap_or(false),
                            })),
                            "bitbucket": bitbucket_id.map(|id| json!({
                                "bitbucketId": id,
                                "bitbucketUsername": r.get::<Option<String>, _>("bitbucketUsername"),
                                "isConfigured": r.get::<Option<bool>, _>("bitbucketIsConfigured").unwrap_or(false),
                                "isDeprecated": r.get::<Option<bool>, _>("bitbucketIsDeprecated").unwrap_or(false),
                            })),
                            "gitea": gitea_id.map(|id| json!({
                                "giteaId": id,
                                "giteaUrl": r.get::<String, _>("giteaUrl"),
                                "clientId": r.get::<Option<String>, _>("giteaClientId"),
                                "isConfigured": r.get::<Option<bool>, _>("giteaIsConfigured").unwrap_or(false),
                            })),
                            "azureDevops": azure_id.map(|id| json!({
                                "azureDevopsId": id,
                                "organizationUrl": r.get::<String, _>("azureOrganizationUrl"),
                            })),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // gitProvider.allForPermissions (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitProvider.allForPermissions", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "member", "update")?;

                let rows = sqlx::query(
                    r#"
                    SELECT
                        "gitProviderId",
                        "name",
                        "providerType"::text AS "providerType"
                    FROM "git_provider"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&services.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .into_iter()
                    .map(|r| {
                        json!({
                            "gitProviderId": r.get::<String, _>("gitProviderId"),
                            "name": r.get::<String, _>("name"),
                            "providerType": r.get::<String, _>("providerType"),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // gitProvider.toggleShare (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitProvider.toggleShare", move |input, ctx| {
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

                let parsed: ToggleShareInput = parse_input(input)?;
                if parsed.git_provider_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitProviderId is required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT "gitProviderId", "organizationId", "userId"
                    FROM "git_provider"
                    WHERE "gitProviderId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.git_provider_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Git Provider not found")
                })?;

                let provider_org_id: String = existing.get("organizationId");
                let provider_user_id: String = existing.get("userId");

                if provider_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Git Provider not found",
                    ));
                }

                if provider_user_id != session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only the owner can share this provider",
                    ));
                }

                let updated = sqlx::query(
                    r#"
                    UPDATE "git_provider"
                    SET "sharedWithOrganization" = $1
                    WHERE "gitProviderId" = $2 AND "organizationId" = $3
                    RETURNING
                        "gitProviderId",
                        "name",
                        "providerType"::text AS "providerType",
                        "createdAt",
                        "organizationId",
                        "userId",
                        "sharedWithOrganization"
                    "#,
                )
                .bind(parsed.shared_with_organization)
                .bind(&parsed.git_provider_id)
                .bind(&org_id)
                .fetch_one(&services.pool)
                .await
                .map_err(map_db_err)?;

                Ok(git_provider_row_to_json(&updated))
            }
        });
    }

    // gitProvider.repositoryExclusions (query)
    {
        let services = Arc::clone(&services);
        router.register_query("gitProvider.repositoryExclusions", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "gitProviders", "create")?;

                let parsed: GitProviderIdInput = parse_input(input)?;
                if parsed.git_provider_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitProviderId is required"));
                }

                let (provider_id, provider_type, _org_id, excluded) =
                    load_provider_for_exclusions(
                        &services.pool,
                        &session.user_id,
                        &org_id,
                        &perms,
                        &parsed.git_provider_id,
                    )
                    .await?;

                let (repositories, list_error) = match provider_type.as_str() {
                    "github" => match github::list_repositories_for_git_provider(
                        &services,
                        &provider_id,
                    )
                    .await
                    {
                        Ok(repos) => {
                            let mapped: Vec<Value> = repos
                                .into_iter()
                                .map(|r| {
                                    let id = r
                                        .get("id")
                                        .map(|v| match v {
                                            Value::String(s) => s.clone(),
                                            other => other.to_string(),
                                        })
                                        .unwrap_or_default();
                                    let name = r
                                        .get("full_name")
                                        .or_else(|| r.get("name"))
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_owned();
                                    json!({ "id": id, "name": name })
                                })
                                .collect();
                            (mapped, Value::Null)
                        }
                        Err(err) => (Vec::new(), Value::String(err.message)),
                    },
                    _ => (
                        Vec::new(),
                        Value::String(
                            "Listing repositories for this provider type is not yet supported"
                                .to_owned(),
                        ),
                    ),
                };

                Ok(json!({
                    "excludedRepositories": excluded,
                    "repositories": repositories,
                    "listError": list_error,
                }))
            }
        });
    }

    // gitProvider.updateRepositoryExclusions (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation(
            "gitProvider.updateRepositoryExclusions",
            move |input, ctx| {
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

                    let parsed: UpdateRepositoryExclusionsInput = parse_input(input)?;
                    if parsed.git_provider_id.trim().is_empty() {
                        return Err(TrpcError::bad_request("gitProviderId is required"));
                    }
                    if parsed.excluded_repositories.len() > MAX_EXCLUDED_REPOSITORIES {
                        return Err(TrpcError::bad_request(
                            "Too many excluded repositories (maximum 5000)",
                        ));
                    }
                    for repo in &parsed.excluded_repositories {
                        if repo.id.trim().is_empty() || repo.name.trim().is_empty() {
                            return Err(TrpcError::bad_request(
                                "Excluded repository id and name must be non-empty",
                            ));
                        }
                    }

                    let (provider_id, _provider_type, _org_id, _existing) =
                        load_provider_for_exclusions(
                            &services.pool,
                            &session.user_id,
                            &org_id,
                            &perms,
                            &parsed.git_provider_id,
                        )
                        .await?;

                    let deduped = deduplicate_exclusions(parsed.excluded_repositories);
                    let deduped_json = serde_json::to_value(&deduped).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to serialize excluded repositories",
                        )
                    })?;

                    sqlx::query(
                        r#"
                        UPDATE "git_provider"
                        SET "excludedRepositories" = $1
                        WHERE "gitProviderId" = $2 AND "organizationId" = $3
                        "#,
                    )
                    .bind(&deduped_json)
                    .bind(&provider_id)
                    .bind(&org_id)
                    .execute(&services.pool)
                    .await
                    .map_err(map_db_err)?;

                    Ok(deduped_json)
                }
            },
        );
    }

    // gitProvider.remove (mutation)
    {
        let services = Arc::clone(&services);
        router.register_mutation("gitProvider.remove", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let (session, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "gitProviders", "delete")?;
                require_sensitive_verification(
                    &services,
                    &session.session_id,
                    is_api_key_request(&ctx),
                )
                .await?;

                let parsed: GitProviderIdInput = parse_input(input)?;
                if parsed.git_provider_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("gitProviderId is required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT "gitProviderId", "organizationId", "userId"
                    FROM "git_provider"
                    WHERE "gitProviderId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.git_provider_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Git Provider not found")
                })?;

                let provider_org_id: String = existing.get("organizationId");
                let provider_user_id: String = existing.get("userId");

                if provider_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Git Provider not found",
                    ));
                }

                if !is_admin_or_owner(&perms) && provider_user_id != session.user_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You can only delete your own Git providers",
                    ));
                }

                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "git_provider"
                    WHERE "gitProviderId" = $1 AND "organizationId" = $2
                    RETURNING
                        "gitProviderId",
                        "name",
                        "providerType"::text AS "providerType",
                        "createdAt",
                        "organizationId",
                        "userId",
                        "sharedWithOrganization"
                    "#,
                )
                .bind(&parsed.git_provider_id)
                .bind(&org_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(TrpcErrorCode::NotFound, "Git Provider not found")
                })?;

                Ok(git_provider_row_to_json(&deleted))
            }
        });
    }
}
