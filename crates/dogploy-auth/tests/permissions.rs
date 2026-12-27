use std::path::Path;

use chrono::{Duration, Utc};
use dogploy_auth::{
    can_access_environment, can_access_project, can_access_server, can_manage_ssh_keys,
    is_admin_or_owner, load_member_permissions, require_org_session, AuthError, AuthSession,
    MemberPermissions,
};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};

static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_database_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.is_empty())
}

async fn setup_migrated_pool() -> Option<(PgPool, tokio::sync::MutexGuard<'static, ()>)> {
    let base_url = test_database_url()?;
    let guard = DB_LOCK.lock().await;
    let mut cfg = DbConfig::new(base_url);
    cfg.max_connections = 5;
    cfg.min_connections = 1;
    let pool = connect_pool(&cfg).await.expect("connect to test postgres");

    let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations-upstream");
    let migrations = load_journal_migrations(&migrations_dir).expect("load upstream migrations");
    apply_migrations(&pool, &migrations, false)
        .await
        .expect("apply upstream migrations");

    sqlx::query(
        r#"TRUNCATE TABLE "session", "account", "apikey", "member", "organization", "webServerSettings", "user" CASCADE"#,
    )
    .execute(&pool)
    .await
    .expect("truncate auth tables");

    Some((pool, guard))
}

fn base_permissions(role: &str) -> MemberPermissions {
    MemberPermissions {
        member_id: "mem-1".to_owned(),
        organization_id: "org-1".to_owned(),
        user_id: "user-1".to_owned(),
        role: role.to_owned(),
        can_create_projects: false,
        can_access_to_ssh_keys: false,
        can_create_services: false,
        can_delete_projects: false,
        can_delete_services: false,
        can_access_to_docker: false,
        can_access_to_api: false,
        can_access_to_git_providers: false,
        can_access_to_traefik_files: false,
        can_create_environments: false,
        can_delete_environments: false,
        accessed_projects: Vec::new(),
        accessed_environments: Vec::new(),
        accessed_services: Vec::new(),
        accessed_git_providers: Vec::new(),
        accessed_servers: Vec::new(),
    }
}

fn sample_session(active_organization_id: Option<&str>) -> AuthSession {
    AuthSession {
        session_id: "sess-1".to_owned(),
        user_id: "user-1".to_owned(),
        email: "user@example.com".to_owned(),
        name: "Test".to_owned(),
        role: "member".to_owned(),
        active_organization_id: active_organization_id.map(str::to_owned),
        two_factor_enabled: false,
        expires_at: Utc::now() + Duration::hours(1),
    }
}

async fn seed_user_and_org(pool: &PgPool, user_id: &str, email: &str, org_id: &str) {
    let now_utc = Utc::now();
    let now = now_utc.naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "user" ("id", "firstName", "lastName", "createdAt", "created_at", "email", "email_verified", "updated_at", "role", "two_factor_enabled")
        VALUES ($1, 'Test', 'User', $2, $3, $4, true, $3, 'user', false)
        "#,
    )
    .bind(user_id)
    .bind(now_utc.to_rfc3339())
    .bind(now)
    .bind(email)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
        VALUES ($1, $1, $1, $2, $3)
        "#,
    )
    .bind(org_id)
    .bind(now)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("insert organization");
}

#[test]
fn test_owner_and_admin_bypass_project_env_server_allowlists() {
    for role in ["owner", "admin"] {
        let perms = base_permissions(role);
        assert!(is_admin_or_owner(&perms), "{role} must be admin or owner");
        assert!(can_access_project(&perms, "proj-any"));
        assert!(can_access_environment(&perms, "env-any"));
        assert!(can_access_server(&perms, "srv-any"));
        assert!(can_manage_ssh_keys(&perms));
    }

    for non_exact in ["Owner", "ADMIN", "superadmin"] {
        let perms = base_permissions(non_exact);
        assert!(!is_admin_or_owner(&perms), "{non_exact} must not bypass");
        assert!(!can_access_project(&perms, "proj-any"));
        assert!(!can_access_environment(&perms, "env-any"));
        assert!(!can_access_server(&perms, "srv-any"));
        assert!(!can_manage_ssh_keys(&perms));
    }
}

#[test]
fn test_member_scoped_to_accessed_lists_and_can_flags() {
    let mut member = base_permissions("member");
    member.accessed_projects = vec!["proj-1".to_owned()];
    member.accessed_environments = vec!["env-1".to_owned()];
    member.accessed_servers = vec!["srv-1".to_owned()];
    member.can_access_to_ssh_keys = false;

    assert!(!is_admin_or_owner(&member));
    assert!(can_access_project(&member, "proj-1"));
    assert!(!can_access_project(&member, "proj-2"));
    assert!(can_access_environment(&member, "env-1"));
    assert!(!can_access_environment(&member, "env-2"));
    assert!(can_access_server(&member, "srv-1"));
    assert!(!can_access_server(&member, "srv-2"));
    assert!(!can_manage_ssh_keys(&member));

    member.can_access_to_ssh_keys = true;
    assert!(can_manage_ssh_keys(&member));

    // Unrecognized/custom roles must fail closed in OSS (no custom-role support).
    let mut custom = member;
    custom.role = "custom-role".to_owned();
    assert!(!is_admin_or_owner(&custom));
    assert!(!can_access_project(&custom, "proj-1"));
    assert!(!can_access_environment(&custom, "env-1"));
    assert!(!can_access_server(&custom, "srv-1"));
    assert!(!can_manage_ssh_keys(&custom));
}

#[test]
fn test_require_org_session_fails_closed() {
    assert!(matches!(
        require_org_session(None),
        Err(AuthError::Unauthorized)
    ));

    let no_org = sample_session(None);
    assert!(matches!(
        require_org_session(Some(&no_org)),
        Err(AuthError::Forbidden)
    ));

    let empty_org = sample_session(Some(""));
    assert!(matches!(
        require_org_session(Some(&empty_org)),
        Err(AuthError::Forbidden)
    ));

    let active = sample_session(Some("org-123"));
    let (session, org_id) = require_org_session(Some(&active)).expect("valid org session");
    assert_eq!(session.user_id, "user-1");
    assert_eq!(org_id, "org-123");
}

#[tokio::test]
async fn test_cross_org_member_lookup_returns_none() {
    let Some((pool, _guard)) = setup_migrated_pool().await else {
        eprintln!("skipping test_cross_org_member_lookup_returns_none: TEST_DATABASE_URL not set");
        return;
    };

    let now = Utc::now().naive_utc();
    seed_user_and_org(&pool, "user-a", "a@example.com", "org-a").await;
    sqlx::query(
        r#"
        INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
        VALUES ('org-b', 'Org B', 'org-b', $1, 'user-a')
        "#,
    )
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert org-b");

    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
        VALUES ('mem-a', 'org-a', 'user-a', 'member', $1)
        "#,
    )
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert member");

    let in_org_a = load_member_permissions(&pool, "user-a", "org-a")
        .await
        .expect("query org-a")
        .expect("member must exist in org-a");
    assert_eq!(in_org_a.member_id, "mem-a");
    assert_eq!(in_org_a.organization_id, "org-a");
    assert_eq!(in_org_a.user_id, "user-a");
    assert_eq!(in_org_a.role, "member");

    let in_org_b = load_member_permissions(&pool, "user-a", "org-b")
        .await
        .expect("query org-b");
    assert!(in_org_b.is_none(), "user-a must not have permissions in org-b");

    let unknown_user = load_member_permissions(&pool, "user-missing", "org-a")
        .await
        .expect("query unknown user");
    assert!(unknown_user.is_none());
}

#[tokio::test]
async fn test_load_member_permissions_reads_real_postgres_typo_columns() {
    let Some((pool, _guard)) = setup_migrated_pool().await else {
        eprintln!(
            "skipping test_load_member_permissions_reads_real_postgres_typo_columns: TEST_DATABASE_URL not set"
        );
        return;
    };

    let now = Utc::now().naive_utc();
    seed_user_and_org(&pool, "user-1", "member@example.com", "org-1").await;

    sqlx::query(
        r#"
        INSERT INTO "member" (
            "id",
            "organization_id",
            "user_id",
            "role",
            "created_at",
            "canCreateProjects",
            "canAccessToSSHKeys",
            "canCreateServices",
            "canDeleteProjects",
            "canDeleteServices",
            "canAccessToDocker",
            "canAccessToAPI",
            "canAccessToGitProviders",
            "canAccessToTraefikFiles",
            "canCreateEnvironments",
            "canDeleteEnvironments",
            "accesedProjects",
            "accessedEnvironments",
            "accesedServices",
            "accessedGitProviders",
            "accessedServers"
        ) VALUES (
            'mem-typo',
            'org-1',
            'user-1',
            'member',
            $1,
            true,
            false,
            true,
            false,
            true,
            false,
            true,
            false,
            true,
            false,
            true,
            ARRAY['proj-alpha', 'proj-beta']::text[],
            ARRAY['env-prod']::text[],
            ARRAY['svc-api', 'svc-worker']::text[],
            ARRAY['git-gh']::text[],
            ARRAY['srv-eu-1', 'srv-us-2']::text[]
        )
        "#,
    )
    .bind(now)
    .execute(&pool)
    .await
    .expect("insert member with typo columns");

    let perms = load_member_permissions(&pool, "user-1", "org-1")
        .await
        .expect("load permissions")
        .expect("member row must exist");

    assert_eq!(
        perms,
        MemberPermissions {
            member_id: "mem-typo".to_owned(),
            organization_id: "org-1".to_owned(),
            user_id: "user-1".to_owned(),
            role: "member".to_owned(),
            can_create_projects: true,
            can_access_to_ssh_keys: false,
            can_create_services: true,
            can_delete_projects: false,
            can_delete_services: true,
            can_access_to_docker: false,
            can_access_to_api: true,
            can_access_to_git_providers: false,
            can_access_to_traefik_files: true,
            can_create_environments: false,
            can_delete_environments: true,
            accessed_projects: vec!["proj-alpha".to_owned(), "proj-beta".to_owned()],
            accessed_environments: vec!["env-prod".to_owned()],
            accessed_services: vec!["svc-api".to_owned(), "svc-worker".to_owned()],
            accessed_git_providers: vec!["git-gh".to_owned()],
            accessed_servers: vec!["srv-eu-1".to_owned(), "srv-us-2".to_owned()],
        }
    );
}
