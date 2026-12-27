//! OSS member RBAC permissions matching Dokploy's upstream `member` schema.
//!
//! Custom/enterprise roles (`organizationRole`) are intentionally not supported;
//! unrecognized roles fail closed.

use sqlx::{PgPool, Row};

use crate::{AuthError, AuthSession};

/// Organization membership record and OSS permission flags loaded from `"member"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPermissions {
    pub member_id: String,
    pub organization_id: String,
    pub user_id: String,
    pub role: String,
    pub can_create_projects: bool,
    pub can_access_to_ssh_keys: bool,
    pub can_create_services: bool,
    pub can_delete_projects: bool,
    pub can_delete_services: bool,
    pub can_access_to_docker: bool,
    pub can_access_to_api: bool,
    pub can_access_to_git_providers: bool,
    pub can_access_to_traefik_files: bool,
    pub can_create_environments: bool,
    pub can_delete_environments: bool,
    pub accessed_projects: Vec<String>,
    pub accessed_environments: Vec<String>,
    pub accessed_services: Vec<String>,
    pub accessed_git_providers: Vec<String>,
    pub accessed_servers: Vec<String>,
}

/// Loads a user's membership permissions strictly scoped to `org_id`.
///
/// Queries Dokploy's exact column names, including the single-`s` legacy columns
/// `"accesedProjects"` and `"accesedServices"`. Returns `Ok(None)` when the user
/// is not a member of `org_id`.
pub async fn load_member_permissions(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
) -> Result<Option<MemberPermissions>, AuthError> {
    let row = sqlx::query(
        r#"
        SELECT
            m."id" AS member_id,
            m."organization_id" AS organization_id,
            m."user_id" AS user_id,
            m."role" AS role,
            m."canCreateProjects" AS can_create_projects,
            m."canAccessToSSHKeys" AS can_access_to_ssh_keys,
            m."canCreateServices" AS can_create_services,
            m."canDeleteProjects" AS can_delete_projects,
            m."canDeleteServices" AS can_delete_services,
            m."canAccessToDocker" AS can_access_to_docker,
            m."canAccessToAPI" AS can_access_to_api,
            m."canAccessToGitProviders" AS can_access_to_git_providers,
            m."canAccessToTraefikFiles" AS can_access_to_traefik_files,
            m."canCreateEnvironments" AS can_create_environments,
            m."canDeleteEnvironments" AS can_delete_environments,
            m."accesedProjects" AS accessed_projects,
            m."accessedEnvironments" AS accessed_environments,
            m."accesedServices" AS accessed_services,
            m."accessedGitProviders" AS accessed_git_providers,
            m."accessedServers" AS accessed_servers
        FROM "member" m
        WHERE m."user_id" = $1
          AND m."organization_id" = $2
        ORDER BY m."is_default" DESC, m."created_at" DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| MemberPermissions {
        member_id: r.get("member_id"),
        organization_id: r.get("organization_id"),
        user_id: r.get("user_id"),
        role: r.get("role"),
        can_create_projects: r.get("can_create_projects"),
        can_access_to_ssh_keys: r.get("can_access_to_ssh_keys"),
        can_create_services: r.get("can_create_services"),
        can_delete_projects: r.get("can_delete_projects"),
        can_delete_services: r.get("can_delete_services"),
        can_access_to_docker: r.get("can_access_to_docker"),
        can_access_to_api: r.get("can_access_to_api"),
        can_access_to_git_providers: r.get("can_access_to_git_providers"),
        can_access_to_traefik_files: r.get("can_access_to_traefik_files"),
        can_create_environments: r.get("can_create_environments"),
        can_delete_environments: r.get("can_delete_environments"),
        accessed_projects: r.get("accessed_projects"),
        accessed_environments: r.get("accessed_environments"),
        accessed_services: r.get("accessed_services"),
        accessed_git_providers: r.get("accessed_git_providers"),
        accessed_servers: r.get("accessed_servers"),
    }))
}

/// Returns `true` for the exact static privileged roles `"owner"` and `"admin"`.
pub fn is_admin_or_owner(perms: &MemberPermissions) -> bool {
    matches!(perms.role.as_str(), "owner" | "admin")
}

/// Checks whether the member may access `project_id`.
///
/// Owners and admins bypass allowlists; `"member"` must list `project_id` in
/// `accessed_projects`; any other role fails closed.
pub fn can_access_project(perms: &MemberPermissions, project_id: &str) -> bool {
    is_admin_or_owner(perms)
        || (perms.role == "member" && perms.accessed_projects.iter().any(|id| id == project_id))
}

/// Checks whether the member may access `env_id`.
///
/// Owners and admins bypass allowlists; `"member"` must list `env_id` in
/// `accessed_environments`; any other role fails closed.
pub fn can_access_environment(perms: &MemberPermissions, env_id: &str) -> bool {
    is_admin_or_owner(perms)
        || (perms.role == "member" && perms.accessed_environments.iter().any(|id| id == env_id))
}

/// Checks whether the member may access `server_id`.
///
/// Owners and admins bypass allowlists; `"member"` must list `server_id` in
/// `accessed_servers`; any other role fails closed.
pub fn can_access_server(perms: &MemberPermissions, server_id: &str) -> bool {
    is_admin_or_owner(perms)
        || (perms.role == "member" && perms.accessed_servers.iter().any(|id| id == server_id))
}

/// Checks whether the member may manage SSH keys.
///
/// Owners and admins always have access; `"member"` requires
/// `can_access_to_ssh_keys`; any other role fails closed.
pub fn can_manage_ssh_keys(perms: &MemberPermissions) -> bool {
    is_admin_or_owner(perms) || (perms.role == "member" && perms.can_access_to_ssh_keys)
}

/// Requires an authenticated session with a non-empty `active_organization_id`.
///
/// Fails closed with [`AuthError::Unauthorized`] when unauthenticated and
/// [`AuthError::Forbidden`] when no active organization is selected.
pub fn require_org_session(
    session: Option<&AuthSession>,
) -> Result<(&AuthSession, &str), AuthError> {
    let Some(session) = session else {
        return Err(AuthError::Unauthorized);
    };
    let Some(org_id) = session
        .active_organization_id
        .as_deref()
        .filter(|id| !id.is_empty())
    else {
        return Err(AuthError::Forbidden);
    };
    Ok((session, org_id))
}
