//! End-to-end integration tests for Phase 1b Task 5: Webhook & OAuth callback REST routes.
//!
//! Requires `TEST_DATABASE_URL` pointing at a reachable Postgres instance (e.g. disposable
//! `postgres:16-alpine` container).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use dogploy_auth::{sign_session_token, AuthState, SESSION_COOKIE_NAME};
use dogploy_crypto::{FieldCipher, ResolvedSecrets};
use dogploy_db::{apply_migrations, connect_pool, load_journal_migrations, DbConfig, PgPool};
use dogploy_queue::{DeploymentQueue, QueueJobSnapshot};
use dogploy_runtime::{BasePaths, SshPool, SshPoolConfig};
use dogploy_server::api::webhooks::{sign_oauth_state, OAuthStatePayload};
use dogploy_server::{build_app, build_trpc_router, AppServices, AppState};
use hmac::{Hmac, Mac};
use reqwest::redirect::Policy;
use reqwest::StatusCode;
use serde_json::json;
use sha2::Sha256;
use sqlx::Row;
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

const TEST_SECRET: &str = "phase1b-webhook-test-secret-0123456789abcdef0123456789abcdef";

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    format!("{pid}_{nanos}")
}

fn migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("migrations-upstream")
}

fn sign_github_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

struct TestHarness {
    admin_url: String,
    db_name: String,
    pool: PgPool,
    base_url: String,
    cipher: FieldCipher,
    auth: Arc<AuthState>,
    enqueued: Arc<Mutex<Vec<QueueJobSnapshot>>>,
    client: reqwest::Client,
    _server_task: tokio::task::JoinHandle<()>,
    _tmp_dir: PathBuf,
}

impl TestHarness {
    async fn start() -> Self {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must be set to run e2e_phase1b tests");

        let db_name = format!("dogploy_p1b_{}", unique_suffix());
        let admin = connect_pool(&DbConfig {
            database_url: admin_url.clone(),
            min_connections: 1,
            max_connections: 2,
            allow_schema_mismatch: false,
        })
        .await
        .expect("connect admin db");

        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin)
            .await
            .expect("create temp db");
        admin.close().await;

        let temp_url = if let Some((prefix, _)) = admin_url.rsplit_once('/') {
            format!("{prefix}/{db_name}")
        } else {
            panic!("invalid TEST_DATABASE_URL");
        };

        let pool = connect_pool(&DbConfig {
            database_url: temp_url,
            min_connections: 1,
            max_connections: 5,
            allow_schema_mismatch: false,
        })
        .await
        .expect("connect temp db");

        let migrations = load_journal_migrations(&migrations_dir()).expect("load migrations");
        apply_migrations(&pool, &migrations, false)
            .await
            .expect("apply migrations");

        let secrets = ResolvedSecrets {
            better_auth_secret: TEST_SECRET.to_owned(),
            encryption_secret: None,
            allow_legacy_decrypt: false,
        };
        let cipher = FieldCipher::new(&secrets, None).expect("cipher");
        let service_cipher = FieldCipher::new(&secrets, None).expect("service cipher");
        let auth = Arc::new(AuthState::new(pool.clone(), TEST_SECRET, false).expect("auth"));

        let enqueued: Arc<Mutex<Vec<QueueJobSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
        let enqueued_cb = Arc::clone(&enqueued);
        let queue = DeploymentQueue::new(
            Arc::new(|_| 1),
            Arc::new(move |job| {
                let enqueued_cb = Arc::clone(&enqueued_cb);
                Box::pin(async move {
                    enqueued_cb.lock().expect("lock").push(job);
                    Ok(())
                })
            }),
        );

        let tmp_dir = std::env::temp_dir().join(format!("dogploy-p1b-{}", unique_suffix()));
        std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");

        let services = Arc::new(AppServices::new(
            pool.clone(),
            service_cipher,
            SshPool::new(SshPoolConfig::default()),
            None,
            queue,
            Arc::clone(&auth),
            BasePaths::new(&tmp_dir),
            false,
        ));
        let trpc = Arc::new(build_trpc_router(Arc::clone(&services)));
        let state = AppState::new(services, trpc, None, "127.0.0.1".to_owned(), 0);
        let app = build_app(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}");
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");

        Self {
            admin_url,
            db_name,
            pool,
            base_url,
            cipher,
            auth,
            enqueued,
            client,
            _server_task: server_task,
            _tmp_dir: tmp_dir,
        }
    }

    async fn seed_user_and_org(&self, tag: &str) -> (String, String, String) {
        let user_id = format!("usr_{tag}_{}", unique_suffix());
        let org_id = format!("org_{tag}_{}", unique_suffix());
        let email = format!("{tag}_{}@example.com", unique_suffix());
        let session_token = format!("sess_tok_{tag}_{}", unique_suffix());
        let session_id = format!("sess_{tag}_{}", unique_suffix());
        let member_id = format!("mem_{tag}_{}", unique_suffix());
        let now = Utc::now().naive_utc();
        let created_str = Utc::now().to_rfc3339();
        let expires = (Utc::now() + ChronoDuration::hours(24)).naive_utc();

        sqlx::query(
            r#"
            INSERT INTO "user" (
                "id", "firstName", "lastName", "email", "email_verified",
                "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
            )
            VALUES ($1, 'Test', 'User', $2, true, $3, $4, $4, 'user', false)
            "#,
        )
        .bind(&user_id)
        .bind(&email)
        .bind(&created_str)
        .bind(now)
        .execute(&self.pool)
        .await
        .expect("insert user");

        sqlx::query(
            r#"
            INSERT INTO "organization" ("id", "name", "slug", "created_at", "owner_id")
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(&org_id)
        .bind(format!("Org {tag}"))
        .bind(format!("org-{tag}-{}", unique_suffix()))
        .bind(now)
        .bind(&user_id)
        .execute(&self.pool)
        .await
        .expect("insert org");

        sqlx::query(
            r#"
            INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at", "canAccessToGitProviders")
            VALUES ($1, $2, $3, 'owner', $4, true)
            "#,
        )
        .bind(&member_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .expect("insert member");

        sqlx::query(
            r#"
            INSERT INTO "session" ("id", "token", "user_id", "active_organization_id", "expires_at", "created_at", "updated_at")
            VALUES ($1, $2, $3, $4, $5, $6, $6)
            "#,
        )
        .bind(&session_id)
        .bind(&session_token)
        .bind(&user_id)
        .bind(&org_id)
        .bind(expires)
        .bind(now)
        .execute(&self.pool)
        .await
        .expect("insert session");

        let signed = sign_session_token(&session_token, TEST_SECRET);
        let cookie = format!("{SESSION_COOKIE_NAME}={signed}");
        (user_id, org_id, cookie)
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_github_app(
        &self,
        org_id: &str,
        user_id: &str,
        installation_id: &str,
        webhook_secret: &str,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> (String, String) {
        let gp_id = format!("gp_gh_{}", unique_suffix());
        let gh_id = format!("gh_{}", unique_suffix());
        let proj_id = format!("proj_{}", unique_suffix());
        let env_id = format!("env_{}", unique_suffix());
        let app_id = format!("app_{}", unique_suffix());
        let now_str = Utc::now().to_rfc3339();
        let enc_secret = self.cipher.encrypt(webhook_secret).expect("encrypt secret");

        sqlx::query(
            r#"
            INSERT INTO "git_provider" ("gitProviderId", "name", "providerType", "createdAt", "organizationId", "userId", "sharedWithOrganization")
            VALUES ($1, 'GH Test', 'github'::"gitProviderType", $2, $3, $4, false)
            "#,
        )
        .bind(&gp_id)
        .bind(&now_str)
        .bind(org_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .expect("insert git_provider");

        sqlx::query(
            r#"
            INSERT INTO "github" ("githubId", "githubAppName", "githubInstallationId", "githubWebhookSecret", "githubUrl", "gitProviderId")
            VALUES ($1, 'test-app', $2, $3, 'https://github.com', $4)
            "#,
        )
        .bind(&gh_id)
        .bind(installation_id)
        .bind(&enc_secret)
        .bind(&gp_id)
        .execute(&self.pool)
        .await
        .expect("insert github");

        sqlx::query(
            r#"
            INSERT INTO "project" ("projectId", "name", "createdAt", "organizationId")
            VALUES ($1, 'Test Project', $2, $3)
            "#,
        )
        .bind(&proj_id)
        .bind(&now_str)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .expect("insert project");

        sqlx::query(
            r#"
            INSERT INTO "environment" ("environmentId", "name", "createdAt", "projectId", "isDefault")
            VALUES ($1, 'production', $2, $3, true)
            "#,
        )
        .bind(&env_id)
        .bind(&now_str)
        .bind(&proj_id)
        .execute(&self.pool)
        .await
        .expect("insert environment");

        sqlx::query(
            r#"
            INSERT INTO "application" (
                "applicationId", "name", "appName", "sourceType", "autoDeploy",
                "triggerType", "owner", "repository", "branch", "githubId",
                "environmentId", "createdAt"
            )
            VALUES ($1, 'Web App', $2, 'github'::"sourceType", true, 'push'::"triggerType", $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(&app_id)
        .bind(format!("webapp-{}", unique_suffix().replace('_', "-")))
        .bind(owner)
        .bind(repo)
        .bind(branch)
        .bind(&gh_id)
        .bind(&env_id)
        .bind(&now_str)
        .execute(&self.pool)
        .await
        .expect("insert application");

        (gh_id, app_id)
    }

    async fn deployment_count(&self) -> i64 {
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "deployment""#)
            .fetch_one(&self.pool)
            .await
            .expect("count deployments")
    }

    async fn teardown(self) {
        self.pool.close().await;
        let _ = std::fs::remove_dir_all(&self._tmp_dir);
        let admin = connect_pool(&DbConfig {
            database_url: self.admin_url,
            min_connections: 1,
            max_connections: 2,
            allow_schema_mismatch: false,
        })
        .await
        .expect("connect admin db for drop");
        sqlx::query(&format!(
            r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
            self.db_name
        ))
        .execute(&admin)
        .await
        .expect("drop temp db");
        admin.close().await;
    }
}

async fn start_mock_oauth_server() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/oauth/token",
            post(|| async {
                Json(json!({
                    "access_token": "gl_mock_access_token_xyz",
                    "refresh_token": "gl_mock_refresh_token_xyz",
                    "expires_in": 7200
                }))
            }),
        )
        .route(
            "/login/oauth/access_token",
            post(|| async {
                Json(json!({
                    "access_token": "gt_mock_access_token_abc",
                    "refresh_token": "gt_mock_refresh_token_abc",
                    "expires_in": 3600
                }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve mock");
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn github_webhook_hmac_verification_and_dispatch() {
    let h = TestHarness::start().await;
    let (user_id, org_id, _cookie) = h.seed_user_and_org("gh").await;
    let secret = "super-secret-webhook-key-12345";
    let (_gh_id, app_id) = h
        .seed_github_app(&org_id, &user_id, "987654", secret, "acme", "web", "main")
        .await;

    let push_main = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "installation": { "id": 987654 },
        "repository": { "name": "web", "owner": { "login": "acme" } },
        "head_commit": { "id": "abc123def456", "message": "feat: deploy me" }
    }))
    .unwrap();

    for path in ["/api/providers/github/webhook", "/api/deploy/github"] {
        // 1. Missing X-Hub-Signature-256 -> 401, zero deployments
        let resp = h
            .client
            .post(format!("{}{path}", h.base_url))
            .header("content-type", "application/json")
            .header("x-github-event", "push")
            .body(push_main.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "missing sig on {path}");
        assert_eq!(h.deployment_count().await, 0);
        assert!(h.enqueued.lock().unwrap().is_empty());

        // 2. Malformed X-Hub-Signature-256 -> 401, zero deployments
        let resp = h
            .client
            .post(format!("{}{path}", h.base_url))
            .header("content-type", "application/json")
            .header("x-github-event", "push")
            .header("x-hub-signature-256", "sha256=not-hex")
            .body(push_main.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "malformed sig on {path}");
        assert_eq!(h.deployment_count().await, 0);
        assert!(h.enqueued.lock().unwrap().is_empty());

        // 3. Tampered X-Hub-Signature-256 -> 401, zero deployments
        let bad_sig = sign_github_payload("wrong-secret", &push_main);
        let resp = h
            .client
            .post(format!("{}{path}", h.base_url))
            .header("content-type", "application/json")
            .header("x-github-event", "push")
            .header("x-hub-signature-256", bad_sig)
            .body(push_main.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "tampered sig on {path}");
        assert_eq!(h.deployment_count().await, 0);
        assert!(h.enqueued.lock().unwrap().is_empty());
    }

    // 4. Valid signed push for mismatched branch -> 200 (ignored), zero deployments
    let push_dev = serde_json::to_vec(&json!({
        "ref": "refs/heads/develop",
        "installation": { "id": 987654 },
        "repository": { "name": "web", "owner": { "login": "acme" } },
        "head_commit": { "id": "deadbeef", "message": "chore: branch mismatch" }
    }))
    .unwrap();
    let dev_sig = sign_github_payload(secret, &push_dev);
    let resp = h
        .client
        .post(format!("{}/api/providers/github/webhook", h.base_url))
        .header("content-type", "application/json")
        .header("x-github-event", "push")
        .header("x-hub-signature-256", dev_sig)
        .body(push_dev)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(h.deployment_count().await, 0);
    assert!(h.enqueued.lock().unwrap().is_empty());

    // 5. Valid signed ping event -> 200, zero deployments
    let ping = serde_json::to_vec(&json!({
        "zen": "Keep it logically awesome.",
        "installation": { "id": 987654 }
    }))
    .unwrap();
    let ping_sig = sign_github_payload(secret, &ping);
    let resp = h
        .client
        .post(format!("{}/api/deploy/github", h.base_url))
        .header("content-type", "application/json")
        .header("x-github-event", "ping")
        .header("x-hub-signature-256", ping_sig)
        .body(ping)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(h.deployment_count().await, 0);

    // 6. Valid signed push for matching repo/branch -> 200, deployment created & enqueued
    let valid_sig = sign_github_payload(secret, &push_main);
    let resp = h
        .client
        .post(format!("{}/api/providers/github/webhook", h.base_url))
        .header("content-type", "application/json")
        .header("x-github-event", "push")
        .header("x-hub-signature-256", valid_sig)
        .body(push_main)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(h.deployment_count().await, 1);

    // Allow queue worker task to invoke processor
    tokio::time::sleep(Duration::from_millis(200)).await;
    {
        let jobs = h.enqueued.lock().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].data.payload["applicationId"], app_id);
    }

    h.teardown().await;
}

#[tokio::test]
async fn oauth_callbacks_enforce_signed_state_and_encrypt_tokens() {
    let h = TestHarness::start().await;
    let (mock_url, mock_handle) = start_mock_oauth_server().await;
    let (user_id, org_id, cookie) = h.seed_user_and_org("oauth").await;
    let (other_user, other_org, other_cookie) = h.seed_user_and_org("other").await;

    // Seed GitLab provider pointing at local mock server
    let gl_gp_id = format!("gp_gl_{}", unique_suffix());
    let gl_id = format!("gl_{}", unique_suffix());
    let now_str = Utc::now().to_rfc3339();
    let enc_gl_secret = h.cipher.encrypt("gl_client_secret").unwrap();

    sqlx::query(
        r#"
        INSERT INTO "git_provider" ("gitProviderId", "name", "providerType", "createdAt", "organizationId", "userId", "sharedWithOrganization")
        VALUES ($1, 'GL Mock', 'gitlab'::"gitProviderType", $2, $3, $4, false)
        "#,
    )
    .bind(&gl_gp_id)
    .bind(&now_str)
    .bind(&org_id)
    .bind(&user_id)
    .execute(&h.pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO "gitlab" ("gitlabId", "application_id", "redirect_uri", "secret", "gitlabUrl", "gitProviderId")
        VALUES ($1, 'gl_app_id', 'http://localhost:3000/api/providers/gitlab/callback', $2, $3, $4)
        "#,
    )
    .bind(&gl_id)
    .bind(&enc_gl_secret)
    .bind(&mock_url)
    .bind(&gl_gp_id)
    .execute(&h.pool)
    .await
    .unwrap();

    // Seed Gitea provider pointing at local mock server
    let gt_gp_id = format!("gp_gt_{}", unique_suffix());
    let gt_id = format!("gt_{}", unique_suffix());
    let enc_gt_secret = h.cipher.encrypt("gt_client_secret").unwrap();

    sqlx::query(
        r#"
        INSERT INTO "git_provider" ("gitProviderId", "name", "providerType", "createdAt", "organizationId", "userId", "sharedWithOrganization")
        VALUES ($1, 'GT Mock', 'gitea'::"gitProviderType", $2, $3, $4, false)
        "#,
    )
    .bind(&gt_gp_id)
    .bind(&now_str)
    .bind(&org_id)
    .bind(&user_id)
    .execute(&h.pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO "gitea" ("giteaId", "giteaUrl", "client_id", "client_secret", "redirect_uri", "gitProviderId")
        VALUES ($1, $2, 'gt_client_id', $3, 'http://localhost:3000/api/providers/gitea/callback', $4)
        "#,
    )
    .bind(&gt_id)
    .bind(&mock_url)
    .bind(&enc_gt_secret)
    .bind(&gt_gp_id)
    .execute(&h.pool)
    .await
    .unwrap();

    // Seed GitHub provider for gh_setup test
    let (gh_id, _) = h
        .seed_github_app(&org_id, &user_id, "", "wh_sec", "org", "repo", "main")
        .await;

    // 1. Missing / tampered / expired state rejected with 400 on all callbacks
    let expired_state = sign_oauth_state(
        &h.auth,
        &OAuthStatePayload {
            action: "gitlab_oauth".to_owned(),
            provider_id: gl_id.clone(),
            user_id: user_id.clone(),
            org_id: org_id.clone(),
            exp: Utc::now().timestamp() - 60,
            nonce: "expired-nonce".to_owned(),
        },
    )
    .unwrap();

    for (path, bad_state) in [
        ("/api/providers/gitlab/callback?code=abc", None),
        ("/api/providers/gitlab/callback?code=abc", Some("tampered.sig")),
        ("/api/providers/gitlab/callback?code=abc", Some(expired_state.as_str())),
        ("/api/providers/gitea/callback?code=abc", None),
        ("/api/providers/gitea/callback?code=abc", Some("tampered.sig")),
        ("/api/providers/github/setup?code=abc&installation_id=42", None),
        ("/api/providers/github/setup?code=abc&installation_id=42", Some("tampered.sig")),
    ] {
        let url = match bad_state {
            Some(s) => format!("{}{path}&state={s}", h.base_url),
            None => format!("{}{path}", h.base_url),
        };
        let resp = h
            .client
            .get(&url)
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 for {url}");
    }

    // 2. GitLab authorize -> callback full roundtrip
    let auth_resp = h
        .client
        .get(format!("{}/api/providers/gitlab/authorize?gitlabId={gl_id}", h.base_url))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = auth_resp.headers().get("location").unwrap().to_str().unwrap().to_owned();
    let gl_state_cookie = auth_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let parsed_loc = reqwest::Url::parse(&location).unwrap();
    let gl_state = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // Missing CSRF cookie must fail closed with 400 even with valid signed state
    let no_cookie_resp = h
        .client
        .get(format!(
            "{}/api/providers/gitlab/callback?code=mock_code&state={gl_state}",
            h.base_url
        ))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(no_cookie_resp.status(), StatusCode::BAD_REQUEST);

    // Cross-user replay of valid state must fail with 403
    let replay_resp = h
        .client
        .get(format!(
            "{}/api/providers/gitlab/callback?code=mock_code&state={gl_state}",
            h.base_url
        ))
        .header("cookie", format!("{other_cookie}; {gl_state_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::FORBIDDEN);
    let _ = (other_user, other_org);

    // Legitimate callback succeeds, stores encrypted tokens (`enc:v1:`)
    let cb_resp = h
        .client
        .get(format!(
            "{}/api/providers/gitlab/callback?code=mock_code&state={gl_state}",
            h.base_url
        ))
        .header("cookie", format!("{cookie}; {gl_state_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        cb_resp.headers().get("location").unwrap().to_str().unwrap(),
        "/settings/git-providers"
    );

    let gl_row = sqlx::query(
        r#"SELECT "access_token", "refresh_token" FROM "gitlab" WHERE "gitlabId" = $1"#,
    )
    .bind(&gl_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    let stored_access: String = gl_row.get("access_token");
    let stored_refresh: String = gl_row.get("refresh_token");
    assert!(stored_access.starts_with("enc:v1:"), "access_token must be encrypted");
    assert!(stored_refresh.starts_with("enc:v1:"), "refresh_token must be encrypted");
    assert_eq!(h.cipher.decrypt(&stored_access).unwrap(), "gl_mock_access_token_xyz");
    assert_eq!(h.cipher.decrypt(&stored_refresh).unwrap(), "gl_mock_refresh_token_xyz");

    // 3. Gitea authorize -> callback full roundtrip
    let gt_auth_resp = h
        .client
        .get(format!("{}/api/providers/gitea/authorize?giteaId={gt_id}", h.base_url))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gt_auth_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let gt_loc = gt_auth_resp.headers().get("location").unwrap().to_str().unwrap().to_owned();
    let gt_state_cookie = gt_auth_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let gt_state = reqwest::Url::parse(&gt_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // Missing CSRF cookie must fail closed with 400 even with valid signed state
    let gt_no_cookie_resp = h
        .client
        .get(format!(
            "{}/api/providers/gitea/callback?code=mock_code&state={gt_state}",
            h.base_url
        ))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gt_no_cookie_resp.status(), StatusCode::BAD_REQUEST);

    let gt_cb_resp = h
        .client
        .get(format!(
            "{}/api/providers/gitea/callback?code=mock_code&state={gt_state}",
            h.base_url
        ))
        .header("cookie", format!("{cookie}; {gt_state_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(gt_cb_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        gt_cb_resp.headers().get("location").unwrap().to_str().unwrap(),
        "/settings/git-providers?connected=true"
    );

    let gt_row = sqlx::query(
        r#"SELECT "access_token", "refresh_token" FROM "gitea" WHERE "giteaId" = $1"#,
    )
    .bind(&gt_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    let gt_access: String = gt_row.get("access_token");
    let gt_refresh: String = gt_row.get("refresh_token");
    assert!(gt_access.starts_with("enc:v1:"));
    assert!(gt_refresh.starts_with("enc:v1:"));
    assert_eq!(h.cipher.decrypt(&gt_access).unwrap(), "gt_mock_access_token_abc");
    assert_eq!(h.cipher.decrypt(&gt_refresh).unwrap(), "gt_mock_refresh_token_abc");

    // 4. GitHub setup callback with valid signed state binds installation_id
    let gh_state = sign_oauth_state(
        &h.auth,
        &OAuthStatePayload {
            action: "gh_setup".to_owned(),
            provider_id: gh_id.clone(),
            user_id: user_id.clone(),
            org_id: org_id.clone(),
            exp: Utc::now().timestamp() + 300,
            nonce: "gh-nonce-1".to_owned(),
        },
    )
    .unwrap();
    let gh_resp = h
        .client
        .get(format!(
            "{}/api/providers/github/setup?code=ok&installation_id=555777&state={gh_state}",
            h.base_url
        ))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gh_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        gh_resp.headers().get("location").unwrap().to_str().unwrap(),
        "/settings/git-providers"
    );
    let inst_id: Option<String> = sqlx::query_scalar(
        r#"SELECT "githubInstallationId" FROM "github" WHERE "githubId" = $1"#,
    )
    .bind(&gh_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(inst_id.as_deref(), Some("555777"));

    mock_handle.abort();
    h.teardown().await;
}

async fn trpc_query(
    client: &reqwest::Client,
    base_url: &str,
    cookie: &str,
    proc_name: &str,
    input: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut url = format!("{base_url}/api/trpc/{proc_name}");
    if let Some(inp) = input {
        let wrapped = json!({ "json": inp });
        let encoded = urlencoding::encode(&wrapped.to_string()).into_owned();
        url = format!("{url}?input={encoded}");
    }
    let resp = client
        .get(&url)
        .header("cookie", cookie)
        .send()
        .await
        .expect("trpc query send");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("trpc query json");
    (status, body)
}

async fn trpc_mutation(
    client: &reqwest::Client,
    base_url: &str,
    cookie: &str,
    proc_name: &str,
    input: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let url = format!("{base_url}/api/trpc/{proc_name}");
    let resp = client
        .post(&url)
        .header("cookie", cookie)
        .json(&json!({ "json": input }))
        .send()
        .await
        .expect("trpc mutation send");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("trpc mutation json");
    (status, body)
}

fn trpc_error_code(body: &serde_json::Value) -> Option<&str> {
    body.get("error")
        .and_then(|e| e.get("json"))
        .and_then(|j| j.get("data"))
        .and_then(|d| d.get("code"))
        .and_then(|c| c.as_str())
}

fn assert_no_secret_leak(value: &serde_json::Value, plaintext_secret: &str) {
    let serialized = value.to_string();
    assert!(
        !serialized.contains(plaintext_secret),
        "plaintext secret leaked in response: {serialized}"
    );
    assert!(
        !serialized.contains("enc:v1:"),
        "ciphertext leaked in response: {serialized}"
    );
    assert!(
        !serialized.contains("\"password\""),
        "password field leaked in response: {serialized}"
    );
}

#[tokio::test]
async fn notification_email_crud_encryption_ssrf_crlf_rbac_and_501() {
    let h = TestHarness::start().await;
    let (_user_a, org_a, cookie_a) = h.seed_user_and_org("email_a").await;
    let (_user_b, _org_b, cookie_b) = h.seed_user_and_org("email_b").await;

    // Seed a plain member inside org_a for RBAC checks
    let member_user_id = format!("usr_mem_{}", unique_suffix());
    let member_email = format!("mem_{}@example.com", unique_suffix());
    let member_session_tok = format!("sess_tok_mem_{}", unique_suffix());
    let member_session_id = format!("sess_mem_{}", unique_suffix());
    let member_id = format!("mem_m_{}", unique_suffix());
    let now = Utc::now().naive_utc();
    let created_str = Utc::now().to_rfc3339();
    let expires = (Utc::now() + ChronoDuration::hours(24)).naive_utc();
    sqlx::query(
        r#"
        INSERT INTO "user" (
            "id", "firstName", "lastName", "email", "email_verified",
            "createdAt", "created_at", "updated_at", "role", "two_factor_enabled"
        )
        VALUES ($1, 'Member', 'User', $2, true, $3, $4, $4, 'user', false)
        "#,
    )
    .bind(&member_user_id)
    .bind(&member_email)
    .bind(&created_str)
    .bind(now)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO "member" ("id", "organization_id", "user_id", "role", "created_at")
        VALUES ($1, $2, $3, 'member', $4)
        "#,
    )
    .bind(&member_id)
    .bind(&org_a)
    .bind(&member_user_id)
    .bind(now)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO "session" ("id", "token", "user_id", "active_organization_id", "expires_at", "created_at", "updated_at")
        VALUES ($1, $2, $3, $4, $5, $6, $6)
        "#,
    )
    .bind(&member_session_id)
    .bind(&member_session_tok)
    .bind(&member_user_id)
    .bind(&org_a)
    .bind(expires)
    .bind(now)
    .execute(&h.pool)
    .await
    .unwrap();
    let member_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        sign_session_token(&member_session_tok, TEST_SECRET)
    );

    // 1. Unported notification.createSlack returns 501 NOT_IMPLEMENTED
    let (status, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.createSlack",
        json!({ "name": "slack-test", "webhookUrl": "https://example.com", "channel": "#ops" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(trpc_error_code(&body), Some("NOT_IMPLEMENTED"));

    // 2. Create email notification — password encrypted as enc:v1: and never returned
    let initial_pw = "super-secret-smtp-password-123!";
    let (status, created_body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.createEmail",
        json!({
            "name": "Ops Alerts",
            "appDeploy": true,
            "appBuildError": true,
            "smtpServer": "127.0.0.1",
            "smtpPort": 1025,
            "username": "mailer@example.com",
            "password": initial_pw,
            "fromAddress": "alerts@example.com",
            "toAddresses": ["oncall@example.com", "dev@example.com"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "createEmail failed: {created_body}");
    assert_no_secret_leak(&created_body, initial_pw);

    let created = &created_body["result"]["data"]["json"];
    let notification_id = created["notificationId"].as_str().unwrap().to_owned();
    let email_id = created["emailId"].as_str().unwrap().to_owned();
    assert_eq!(created["notificationType"], "email");
    assert_eq!(created["email"]["smtpServer"], "127.0.0.1");

    // Verify DB stores encrypted password
    let db_pw: String = sqlx::query_scalar(r#"SELECT "password" FROM "email" WHERE "emailId" = $1"#)
        .bind(&email_id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert!(db_pw.starts_with("enc:v1:"), "expected enc:v1: prefix, got {db_pw}");
    assert_eq!(h.cipher.decrypt(&db_pw).unwrap(), initial_pw);

    // 3. Reads (all, one, getEmailProviders) never leak password or enc:v1:
    for (proc_name, input) in [
        ("notification.all", None),
        ("notification.getEmailProviders", None),
        (
            "notification.one",
            Some(json!({ "notificationId": notification_id })),
        ),
    ] {
        let (st, body) = trpc_query(&h.client, &h.base_url, &cookie_a, proc_name, input).await;
        assert_eq!(st, StatusCode::OK, "{proc_name} failed: {body}");
        assert_no_secret_leak(&body, initial_pw);
    }

    // 4. updateEmail: omit password preserves existing ciphertext
    let (st, upd_preserve) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.updateEmail",
        json!({
            "notificationId": notification_id,
            "emailId": email_id,
            "name": "Ops Alerts Updated"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "updateEmail preserve failed: {upd_preserve}");
    assert_no_secret_leak(&upd_preserve, initial_pw);
    let db_pw_after_omit: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "email" WHERE "emailId" = $1"#)
            .bind(&email_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(db_pw_after_omit, db_pw);

    // updateEmail: new password replaces and re-encrypts
    let rotated_pw = "rotated-smtp-password-456!";
    let (st, upd_rotate) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.updateEmail",
        json!({
            "notificationId": notification_id,
            "emailId": email_id,
            "password": rotated_pw
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "updateEmail rotate failed: {upd_rotate}");
    assert_no_secret_leak(&upd_rotate, rotated_pw);
    let db_pw_rotated: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "email" WHERE "emailId" = $1"#)
            .bind(&email_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(db_pw_rotated.starts_with("enc:v1:"));
    assert_eq!(h.cipher.decrypt(&db_pw_rotated).unwrap(), rotated_pw);

    // updateEmail: explicit null clears password to empty string
    let (st, upd_clear) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.updateEmail",
        json!({
            "notificationId": notification_id,
            "emailId": email_id,
            "password": null
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "updateEmail clear failed: {upd_clear}");
    assert_no_secret_leak(&upd_clear, rotated_pw);
    let db_pw_cleared: String =
        sqlx::query_scalar(r#"SELECT "password" FROM "email" WHERE "emailId" = $1"#)
            .bind(&email_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(db_pw_cleared, "");

    // 5. SSRF metadata hosts rejected with BAD_REQUEST on createEmail, updateEmail, testEmailConnection
    for blocked_host in [
        "169.254.169.254",
        "100.100.100.200",
        "64:ff9b::169.254.169.254",
        "2852039166",
    ] {
        let (st, body) = trpc_mutation(
            &h.client,
            &h.base_url,
            &cookie_a,
            "notification.createEmail",
            json!({
                "name": "SSRF Test",
                "smtpServer": blocked_host,
                "smtpPort": 25,
                "username": "u",
                "password": "p",
                "fromAddress": "from@example.com",
                "toAddresses": ["to@example.com"]
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "createEmail should reject {blocked_host}: {body}"
        );

        let (st, body) = trpc_mutation(
            &h.client,
            &h.base_url,
            &cookie_a,
            "notification.updateEmail",
            json!({
                "notificationId": notification_id,
                "emailId": email_id,
                "smtpServer": blocked_host
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "updateEmail should reject {blocked_host}: {body}"
        );

        let (st, body) = trpc_mutation(
            &h.client,
            &h.base_url,
            &cookie_a,
            "notification.testEmailConnection",
            json!({
                "smtpServer": blocked_host,
                "smtpPort": 25,
                "username": "u",
                "password": "p",
                "fromAddress": "from@example.com",
                "toAddresses": ["to@example.com"]
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "testEmailConnection should reject {blocked_host}: {body}"
        );
    }

    // 6. CRLF header injection rejected in fromAddress, toAddresses, and name
    for (field, payload) in [
        (
            "fromAddress",
            json!({
                "name": "CRLF",
                "smtpServer": "127.0.0.1",
                "smtpPort": 1025,
                "username": "u",
                "password": "p",
                "fromAddress": "a@example.com\r\nBcc: evil@attacker.com",
                "toAddresses": ["b@example.com"]
            }),
        ),
        (
            "toAddresses",
            json!({
                "name": "CRLF",
                "smtpServer": "127.0.0.1",
                "smtpPort": 1025,
                "username": "u",
                "password": "p",
                "fromAddress": "a@example.com",
                "toAddresses": ["b@example.com\r\nSubject: injected"]
            }),
        ),
        (
            "name",
            json!({
                "name": "Ops\r\nInjected",
                "smtpServer": "127.0.0.1",
                "smtpPort": 1025,
                "username": "u",
                "password": "p",
                "fromAddress": "a@example.com",
                "toAddresses": ["b@example.com"]
            }),
        ),
    ] {
        let (st, body) = trpc_mutation(
            &h.client,
            &h.base_url,
            &cookie_a,
            "notification.createEmail",
            payload,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "CRLF injection in {field} should be rejected: {body}"
        );
    }

    // 7. Cross-org isolation returns NOT_FOUND
    let (st, body) = trpc_query(
        &h.client,
        &h.base_url,
        &cookie_b,
        "notification.one",
        Some(json!({ "notificationId": notification_id })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "cross-org one: {body}");
    assert_eq!(trpc_error_code(&body), Some("NOT_FOUND"));

    let (st, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_b,
        "notification.updateEmail",
        json!({
            "notificationId": notification_id,
            "emailId": email_id,
            "name": "Hijack"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "cross-org updateEmail: {body}");

    let (st, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_b,
        "notification.remove",
        json!({ "notificationId": notification_id }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "cross-org remove: {body}");

    // 8. Member RBAC returns FORBIDDEN
    let (st, body) = trpc_query(&h.client, &h.base_url, &member_cookie, "notification.all", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "member all: {body}");
    let (st, body) = trpc_query(
        &h.client,
        &h.base_url,
        &member_cookie,
        "notification.getEmailProviders",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "member getEmailProviders: {body}");
    let (st, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &member_cookie,
        "notification.createEmail",
        json!({
            "name": "Member Attempt",
            "smtpServer": "127.0.0.1",
            "smtpPort": 1025,
            "username": "u",
            "password": "p",
            "fromAddress": "a@example.com",
            "toAddresses": ["b@example.com"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "member createEmail: {body}");
    let (st, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &member_cookie,
        "notification.remove",
        json!({ "notificationId": notification_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "member remove: {body}");

    // 9. Remove deletes both notification and email rows cleanly
    let (st, body) = trpc_mutation(
        &h.client,
        &h.base_url,
        &cookie_a,
        "notification.remove",
        json!({ "notificationId": notification_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "remove failed: {body}");
    let notif_count: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM "notification" WHERE "notificationId" = $1"#,
    )
    .bind(&notification_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    let email_count: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "email" WHERE "emailId" = $1"#)
            .bind(&email_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(notif_count, 0);
    assert_eq!(email_count, 0);

    h.teardown().await;
}
