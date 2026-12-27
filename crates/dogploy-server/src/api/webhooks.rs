//! REST webhook and OAuth/App-manifest callback endpoints for GitHub, GitLab, and Gitea.
//!
//! Routes mounted in `lib.rs`:
//! - `POST /api/deploy/github` — GitHub App webhook deploy endpoint
//! - `POST /api/providers/github/webhook` — GitHub App push webhook dispatch
//! - `GET  /api/providers/github/setup` — GitHub App manifest / installation callback
//! - `GET  /api/providers/gitlab/authorize` — initiates GitLab OAuth flow with signed `state`
//! - `GET  /api/providers/gitlab/callback` — verifies signed `state`, exchanges code, encrypts tokens
//! - `GET  /api/providers/gitea/authorize` — initiates Gitea OAuth flow with signed `state`
//! - `GET  /api/providers/gitea/callback` — verifies signed `state`, exchanges code, encrypts tokens
//!
//! Security invariants:
//! - Webhook endpoints verify `X-Hub-Signature-256` against the exact raw request body
//!   using `git_http::verify_github_hmac_sha256` (constant-time `subtle::ConstantTimeEq`)
//!   BEFORE creating any deployment row or enqueueing any job. Missing, empty, malformed,
//!   tampered signatures, unknown installations, or missing/undecryptable secrets fail closed
//!   with `401 Unauthorized`.
//! - Request bodies on webhook endpoints are capped at `MAX_WEBHOOK_BODY_BYTES` (5 MiB).
//! - OAuth `/authorize` endpoints require an authenticated session with active org and
//!   `can_manage_provider_secrets`, and mint a domain-separated HMAC-SHA256 signed `state`
//!   binding `{ action, provider_id, user_id, org_id, exp, nonce }`, plus an `HttpOnly;
//!   SameSite=Lax` double-submit cookie.
//! - OAuth `/callback` and `/setup` endpoints validate the signed `state` in constant time,
//!   enforce expiration, verify `user_id`/`org_id` match the authenticated session, verify
//!   the CSRF cookie when applicable in constant time, and never trust arbitrary provider IDs
//!   from query parameters without a valid signed `state`.
//! - All outbound HTTP token/manifest exchanges validate target URLs via
//!   `git_http::validate_outbound_url` and use `git_http::build_http_client` (redirects off).
//! - Database transactions are never held across outbound HTTP calls.
//! - All received secrets/tokens are encrypted with `FieldCipher` (`enc:v1:`) before storage.
//! - Redirects only ever target hardcoded internal `/settings/git-providers` paths (no open redirect).

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use dogploy_auth::{load_member_permissions, resolve_session, AuthSession, AuthState, MemberPermissions};
use dogploy_queue::{DeploymentJob, DeploymentTarget};
use reqwest::header::ACCEPT;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{generate_id, generate_random_secret, has_permission};
use crate::api::git_http::{
    build_http_client, constant_time_eq_str, decrypt_secret_opt, validate_outbound_url,
    verify_github_hmac_sha256,
};
use crate::api::git_provider::can_manage_provider_secrets;
use crate::api::github;
use crate::deployer::{resolve_log_file_path, validate_safe_segment};
use crate::routes::AppState;

pub const MAX_WEBHOOK_BODY_BYTES: usize = 5 * 1024 * 1024;
pub const OAUTH_STATE_TTL_SECS: i64 = 600;
const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const GITLAB_STATE_COOKIE: &str = "gitlab_oauth_state";
const GITEA_STATE_COOKIE: &str = "gitea_oauth_state";
const SKIP_KEYWORDS: &[&str] = &[
    "[skip ci]",
    "[ci skip]",
    "[no ci]",
    "[skip actions]",
    "[actions skip]",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthStatePayload {
    pub action: String,
    pub provider_id: String,
    pub user_id: String,
    pub org_id: String,
    pub exp: i64,
    pub nonce: String,
}

/// Mints a domain-separated HMAC-SHA256 signed `state` token.
pub fn sign_oauth_state(
    auth: &AuthState,
    payload: &OAuthStatePayload,
) -> Result<String, serde_json::Error> {
    let json_bytes = serde_json::to_vec(payload)?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(json_bytes);
    let sig = auth.oauth_state_signature(&encoded_payload);
    Ok(format!("{encoded_payload}.{sig}"))
}

/// Verifies a signed `state` token in constant time, enforces expiry, and checks `expected_action`.
pub fn verify_oauth_state(
    auth: &AuthState,
    token: &str,
    expected_action: Option<&str>,
) -> Option<OAuthStatePayload> {
    let (encoded_payload, sig) = token.split_once('.')?;
    if encoded_payload.is_empty() || sig.is_empty() || sig.contains('.') {
        return None;
    }
    if !auth.verify_oauth_state_signature(encoded_payload, sig) {
        return None;
    }
    let json_bytes = URL_SAFE_NO_PAD.decode(encoded_payload).ok()?;
    let payload: OAuthStatePayload = serde_json::from_slice(&json_bytes).ok()?;

    if payload.user_id.trim().is_empty()
        || payload.org_id.trim().is_empty()
        || payload.nonce.trim().is_empty()
        || payload.action.trim().is_empty()
    {
        return None;
    }
    if payload.exp < Utc::now().timestamp() {
        return None;
    }
    if let Some(expected) = expected_action {
        if payload.action != expected {
            return None;
        }
    }
    Some(payload)
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn webhook_msg(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

fn redirect_internal(path: &'static str, set_cookie: Option<String>) -> Response {
    let mut resp = Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, path)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .expect("static redirect response");
    if let Some(cookie) = set_cookie {
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
    }
    resp
}

fn redirect_external(url: &str, set_cookie: Option<String>) -> Response {
    let Ok(loc) = HeaderValue::from_str(url) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid redirect URL");
    };
    let mut resp = Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, loc)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .expect("redirect response");
    if let Some(cookie) = set_cookie {
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
    }
    resp
}

fn build_state_cookie(name: &str, value: &str, max_age: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}")
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE).iter() {
        let Ok(s) = raw.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

async fn require_org_session_and_perms(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(AuthSession, String, MemberPermissions), Response> {
    let session = match resolve_session(&state.services.auth, headers).await {
        Ok(Some(s)) => s,
        Ok(None) => return Err(json_error(StatusCode::UNAUTHORIZED, "Unauthorized")),
        Err(err) => {
            tracing::error!(error = %err, "failed to resolve session");
            return Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication backend error",
            ));
        }
    };
    let Some(org_id) = session
        .active_organization_id
        .clone()
        .filter(|id| !id.is_empty())
    else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };

    let perms = match load_member_permissions(&state.services.pool, &session.user_id, &org_id).await
    {
        Ok(Some(p)) => p,
        Ok(None) => return Err(json_error(StatusCode::FORBIDDEN, "Forbidden")),
        Err(err) => {
            tracing::error!(error = %err, "failed to load member permissions");
            return Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error",
            ));
        }
    };

    Ok((session, org_id, perms))
}

// ---------------------------------------------------------------------------
// Glob / watchPaths / triggerTags helpers
// ---------------------------------------------------------------------------

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (pn, tn) = (p.len(), t.len());
    let mut dp = vec![vec![false; tn + 1]; pn + 1];
    dp[0][0] = true;

    for i in 1..=pn {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }

    for i in 1..=pn {
        for j in 1..=tn {
            if p[i - 1] == '*' {
                let is_doublestar = i >= 2 && p[i - 2] == '*';
                if is_doublestar {
                    // `**` matches zero or more chars including `/`
                    dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
                } else {
                    // single `*` matches any char except `/`
                    dp[i][j] = dp[i - 1][j] || (t[j - 1] != '/' && dp[i][j - 1]);
                }
            } else if p[i - 1] == '?' {
                dp[i][j] = t[j - 1] != '/' && dp[i - 1][j - 1];
            } else {
                dp[i][j] = p[i - 1] == t[j - 1] && dp[i - 1][j - 1];
            }
        }
    }
    dp[pn][tn]
}

fn should_deploy(watch_paths: Option<&[String]>, changed_files: &[String]) -> bool {
    let Some(paths) = watch_paths.filter(|p| !p.is_empty()) else {
        return true;
    };
    if changed_files.is_empty() {
        return false;
    }
    paths.iter().any(|pattern| {
        let pat = pattern.trim().trim_start_matches("./");
        if pat.is_empty() {
            return false;
        }
        changed_files.iter().any(|file| {
            let f = file.trim().trim_start_matches("./");
            glob_match(pat, f)
        })
    })
}

fn matches_trigger_tags(tag_name: &str, trigger_tags: Option<&[String]>) -> bool {
    let Some(tags) = trigger_tags.filter(|t| !t.is_empty()) else {
        return true;
    };
    tags.iter().any(|pattern| {
        let pat = pattern.trim();
        !pat.is_empty() && glob_match(pat, tag_name)
    })
}

fn extract_commit_message(body: &Value) -> String {
    if let Some(msg) = body
        .get("head_commit")
        .and_then(|c| c.get("message"))
        .and_then(Value::as_str)
    {
        return msg.to_owned();
    }
    if let Some(msg) = body
        .get("commits")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(|c| c.get("message"))
        .and_then(Value::as_str)
    {
        return msg.to_owned();
    }
    "Webhook deployment".to_owned()
}

fn extract_commit_hash(body: &Value) -> String {
    body.get("head_commit")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .or_else(|| body.get("after").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned()
}

fn extract_changed_files(body: &Value) -> Vec<String> {
    let Some(commits) = body.get("commits").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for commit in commits {
        for key in ["added", "modified", "removed"] {
            if let Some(list) = commit.get(key).and_then(Value::as_array) {
                for item in list {
                    if let Some(s) = item.as_str() {
                        files.push(s.to_owned());
                    }
                }
            }
        }
    }
    files
}

fn extract_repo_owner(body: &Value) -> Option<String> {
    let owner = body.get("repository")?.get("owner")?;
    owner
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| owner.get("login").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_installation_id(body: &Value) -> Option<String> {
    let id_val = body.get("installation")?.get("id")?;
    match id_val {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

async fn enqueue_app_deploy(
    state: &AppState,
    application_id: &str,
    app_name: &str,
    server_id: Option<&str>,
    build_server_id: Option<&str>,
    title: &str,
    description: &str,
) -> Result<(), String> {
    validate_safe_segment(app_name, "appName")?;
    let deployment_id = generate_id();
    let log_path = resolve_log_file_path(&state.services.paths, app_name, &deployment_id)?;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "applicationId", "serverId", "buildServerId", "createdAt"
        )
        VALUES ($1, $2, $3, 'running'::"deploymentStatus", $4, $5, $6, $7, $8)
        "#,
    )
    .bind(&deployment_id)
    .bind(title)
    .bind(description)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(application_id)
    .bind(server_id)
    .bind(build_server_id)
    .bind(&now_str)
    .execute(&state.services.pool)
    .await
    .map_err(|e| format!("db insert failed: {e}"))?;

    let job = DeploymentJob {
        server_id: server_id.map(str::to_owned),
        target: DeploymentTarget::Application {
            application_id: application_id.to_owned(),
        },
        payload: json!({
            "deploymentId": deployment_id,
            "applicationId": application_id,
            "title": title,
            "description": description,
            "type": "deploy",
            "applicationType": "application",
            "server": server_id.is_some(),
            "serverId": server_id,
        }),
    };

    state
        .services
        .queue
        .add("deployments".to_owned(), job)
        .await
        .map_err(|_| "deployment queue unavailable".to_owned())?;

    Ok(())
}

async fn enqueue_compose_deploy(
    state: &AppState,
    compose_id: &str,
    app_name: &str,
    server_id: Option<&str>,
    title: &str,
    description: &str,
) -> Result<(), String> {
    validate_safe_segment(app_name, "appName")?;
    let deployment_id = generate_id();
    let log_path = resolve_log_file_path(&state.services.paths, app_name, &deployment_id)?;
    let now_str = Utc::now().to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "composeId", "serverId", "createdAt"
        )
        VALUES ($1, $2, $3, 'running'::"deploymentStatus", $4, $5, $6, $7)
        "#,
    )
    .bind(&deployment_id)
    .bind(title)
    .bind(description)
    .bind(log_path.to_string_lossy().as_ref())
    .bind(compose_id)
    .bind(server_id)
    .bind(&now_str)
    .execute(&state.services.pool)
    .await
    .map_err(|e| format!("db insert failed: {e}"))?;

    let job = DeploymentJob {
        server_id: server_id.map(str::to_owned),
        target: DeploymentTarget::Compose {
            compose_id: compose_id.to_owned(),
        },
        payload: json!({
            "deploymentId": deployment_id,
            "composeId": compose_id,
            "title": title,
            "description": description,
            "type": "deploy",
            "applicationType": "compose",
            "server": server_id.is_some(),
            "serverId": server_id,
        }),
    };

    state
        .services
        .queue
        .add("deployments".to_owned(), job)
        .await
        .map_err(|_| "deployment queue unavailable".to_owned())?;

    Ok(())
}

// ---------------------------------------------------------------------------
// 1 & 3. POST /api/deploy/github & POST /api/providers/github/webhook
// ---------------------------------------------------------------------------

async fn handle_github_webhook(state: AppState, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let headers = parts.headers;

    let raw_body = match to_bytes(body, MAX_WEBHOOK_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            if err.to_string().contains("length limit") {
                return webhook_msg(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large");
            }
            return webhook_msg(StatusCode::BAD_REQUEST, "Invalid request body");
        }
    };

    // Fail closed immediately if signature header is missing or empty.
    let Some(sig_header) = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return webhook_msg(StatusCode::UNAUTHORIZED, "Missing signature header");
    };

    let Ok(payload) = serde_json::from_slice::<Value>(&raw_body) else {
        return webhook_msg(StatusCode::BAD_REQUEST, "Invalid JSON payload");
    };

    let Some(installation_id) = extract_installation_id(&payload) else {
        return webhook_msg(StatusCode::BAD_REQUEST, "Github Installation not found");
    };

    let gh_row = match sqlx::query(
        r#"
        SELECT "githubId", "githubWebhookSecret"
        FROM "github"
        WHERE "githubInstallationId" = $1
        LIMIT 1
        "#,
    )
    .bind(&installation_id)
    .fetch_optional(&state.services.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return webhook_msg(StatusCode::UNAUTHORIZED, "Unauthorized"),
        Err(err) => {
            tracing::error!(error = %err, "database error looking up github installation");
            return webhook_msg(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    let github_id: String = gh_row.get("githubId");
    let raw_secret: Option<String> = gh_row.get("githubWebhookSecret");

    let secret = match decrypt_secret_opt(&state.services.cipher, raw_secret.as_deref()) {
        Ok(Some(s)) if !s.is_empty() => s,
        Ok(_) => return webhook_msg(StatusCode::UNAUTHORIZED, "Unauthorized"),
        Err(_) => {
            tracing::error!(github_id = %github_id, "failed to decrypt github webhook secret");
            return webhook_msg(StatusCode::UNAUTHORIZED, "Unauthorized");
        }
    };

    if !verify_github_hmac_sha256(&secret, &raw_body, sig_header) {
        return webhook_msg(StatusCode::UNAUTHORIZED, "Unauthorized");
    }

    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");

    if event == "ping" {
        return webhook_msg(StatusCode::OK, "Ping received, webhook is active");
    }

    if event != "push" {
        return webhook_msg(StatusCode::OK, "Event ignored");
    }

    let commit_message = extract_commit_message(&payload);
    if SKIP_KEYWORDS.iter().any(|kw| commit_message.contains(kw)) {
        return webhook_msg(
            StatusCode::OK,
            "Deployment skipped: commit message contains skip keyword",
        );
    }

    let git_ref = payload
        .get("ref")
        .and_then(Value::as_str)
        .unwrap_or("");
    let repository = payload
        .get("repository")
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(owner) = extract_repo_owner(&payload) else {
        return webhook_msg(StatusCode::OK, "No apps to deploy");
    };
    if repository.is_empty() {
        return webhook_msg(StatusCode::OK, "No apps to deploy");
    }

    // Tag push handling
    if let Some(tag_name) = git_ref.strip_prefix("refs/tags/") {
        if payload.get("deleted").and_then(Value::as_bool).unwrap_or(false) {
            return webhook_msg(StatusCode::OK, "Tag deletion does not trigger deployment");
        }
        if tag_name.is_empty() {
            return webhook_msg(StatusCode::OK, "No apps configured to deploy on this tag");
        }
        return dispatch_github_tag_push(&state, &github_id, &owner, repository, tag_name).await;
    }

    // Branch push handling
    let Some(branch_name) = git_ref.strip_prefix("refs/heads/") else {
        return webhook_msg(StatusCode::OK, "No apps to deploy");
    };
    if branch_name.is_empty() {
        return webhook_msg(StatusCode::OK, "No apps to deploy");
    }

    let commit_hash = extract_commit_hash(&payload);
    let description = format!("Hash: {commit_hash}");
    let changed_files = extract_changed_files(&payload);

    let apps = match sqlx::query(
        r#"
        SELECT "applicationId", "appName", "serverId", "buildServerId", "watchPaths"
        FROM "application"
        WHERE "sourceType" = 'github'::"sourceType"
          AND "autoDeploy" = true
          AND "triggerType" = 'push'::"triggerType"
          AND "branch" = $1
          AND "repository" = $2
          AND "owner" = $3
          AND "githubId" = $4
        "#,
    )
    .bind(branch_name)
    .bind(repository)
    .bind(&owner)
    .bind(&github_id)
    .fetch_all(&state.services.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "database error querying matching applications");
            return webhook_msg(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    let mut deployed_count: usize = 0;
    for row in apps {
        let app_id: String = row.get("applicationId");
        let app_name: String = row.get("appName");
        let server_id: Option<String> = row.get("serverId");
        let build_server_id: Option<String> = row.get("buildServerId");
        let watch_paths: Option<Vec<String>> = row.get("watchPaths");

        if !should_deploy(watch_paths.as_deref(), &changed_files) {
            continue;
        }
        if let Err(err) = enqueue_app_deploy(
            &state,
            &app_id,
            &app_name,
            server_id.as_deref(),
            build_server_id.as_deref(),
            &commit_message,
            &description,
        )
        .await
        {
            tracing::error!(application_id = %app_id, error = %err, "failed to enqueue app deploy");
            return webhook_msg(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to enqueue deployment",
            );
        }
        deployed_count += 1;
    }

    let compose_apps = match sqlx::query(
        r#"
        SELECT "composeId", "appName", "serverId", "watchPaths"
        FROM "compose"
        WHERE "sourceType" = 'github'::"sourceTypeCompose"
          AND "autoDeploy" = true
          AND "triggerType" = 'push'::"triggerType"
          AND "branch" = $1
          AND "repository" = $2
          AND "owner" = $3
          AND "githubId" = $4
        "#,
    )
    .bind(branch_name)
    .bind(repository)
    .bind(&owner)
    .bind(&github_id)
    .fetch_all(&state.services.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "database error querying matching compose apps");
            return webhook_msg(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    for row in compose_apps {
        let compose_id: String = row.get("composeId");
        let app_name: String = row.get("appName");
        let server_id: Option<String> = row.get("serverId");
        let watch_paths: Option<Vec<String>> = row.get("watchPaths");

        if !should_deploy(watch_paths.as_deref(), &changed_files) {
            continue;
        }
        if let Err(err) = enqueue_compose_deploy(
            &state,
            &compose_id,
            &app_name,
            server_id.as_deref(),
            &commit_message,
            &description,
        )
        .await
        {
            tracing::error!(compose_id = %compose_id, error = %err, "failed to enqueue compose deploy");
            return webhook_msg(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to enqueue deployment",
            );
        }
        deployed_count += 1;
    }

    if deployed_count == 0 {
        webhook_msg(StatusCode::OK, "No apps to deploy")
    } else {
        webhook_msg(StatusCode::OK, &format!("Deployed {deployed_count} apps"))
    }
}

async fn dispatch_github_tag_push(
    state: &AppState,
    github_id: &str,
    owner: &str,
    repository: &str,
    tag_name: &str,
) -> Response {
    let title = format!("Tag created: {tag_name}");
    let description = format!("Tag: {tag_name}");

    let apps = match sqlx::query(
        r#"
        SELECT "applicationId", "appName", "serverId", "buildServerId", "triggerTags"
        FROM "application"
        WHERE "sourceType" = 'github'::"sourceType"
          AND "autoDeploy" = true
          AND "triggerType" = 'tag'::"triggerType"
          AND "repository" = $1
          AND "owner" = $2
          AND "githubId" = $3
        "#,
    )
    .bind(repository)
    .bind(owner)
    .bind(github_id)
    .fetch_all(&state.services.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "database error querying tag applications");
            return webhook_msg(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    let mut deployed_count: usize = 0;
    for row in apps {
        let app_id: String = row.get("applicationId");
        let app_name: String = row.get("appName");
        let server_id: Option<String> = row.get("serverId");
        let build_server_id: Option<String> = row.get("buildServerId");
        let trigger_tags: Option<Vec<String>> = row.get("triggerTags");

        if !matches_trigger_tags(tag_name, trigger_tags.as_deref()) {
            continue;
        }
        if let Err(err) = enqueue_app_deploy(
            state,
            &app_id,
            &app_name,
            server_id.as_deref(),
            build_server_id.as_deref(),
            &title,
            &description,
        )
        .await
        {
            tracing::error!(application_id = %app_id, error = %err, "failed to enqueue tag app deploy");
            return webhook_msg(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to enqueue deployment",
            );
        }
        deployed_count += 1;
    }

    let compose_apps = match sqlx::query(
        r#"
        SELECT "composeId", "appName", "serverId", "triggerTags"
        FROM "compose"
        WHERE "sourceType" = 'github'::"sourceTypeCompose"
          AND "autoDeploy" = true
          AND "triggerType" = 'tag'::"triggerType"
          AND "repository" = $1
          AND "owner" = $2
          AND "githubId" = $3
        "#,
    )
    .bind(repository)
    .bind(owner)
    .bind(github_id)
    .fetch_all(&state.services.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "database error querying tag compose apps");
            return webhook_msg(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    for row in compose_apps {
        let compose_id: String = row.get("composeId");
        let app_name: String = row.get("appName");
        let server_id: Option<String> = row.get("serverId");
        let trigger_tags: Option<Vec<String>> = row.get("triggerTags");

        if !matches_trigger_tags(tag_name, trigger_tags.as_deref()) {
            continue;
        }
        if let Err(err) = enqueue_compose_deploy(
            state,
            &compose_id,
            &app_name,
            server_id.as_deref(),
            &title,
            &description,
        )
        .await
        {
            tracing::error!(compose_id = %compose_id, error = %err, "failed to enqueue tag compose deploy");
            return webhook_msg(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to enqueue deployment",
            );
        }
        deployed_count += 1;
    }

    if deployed_count == 0 {
        webhook_msg(StatusCode::OK, "No apps configured to deploy on this tag")
    } else {
        webhook_msg(
            StatusCode::OK,
            &format!("Deployed {deployed_count} apps based on tag {tag_name}"),
        )
    }
}

pub async fn post_deploy_github(State(state): State<AppState>, req: Request) -> Response {
    handle_github_webhook(state, req).await
}

pub async fn post_github_webhook(State(state): State<AppState>, req: Request) -> Response {
    handle_github_webhook(state, req).await
}

// ---------------------------------------------------------------------------
// 2. GET /api/providers/github/setup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct GithubSetupQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub installation_id: Option<String>,
    #[serde(default, rename = "githubUrl")]
    pub github_url: Option<String>,
}

pub async fn get_github_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GithubSetupQuery>,
) -> Response {
    let (session, org_id, perms) = match require_org_session_and_perms(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if !has_permission(&perms, "gitProviders", "create") {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let Some(state_token) = query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid state");
    };
    let Some(state_payload) = verify_oauth_state(&state.services.auth, state_token, None) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid or expired state");
    };
    if state_payload.user_id != session.user_id || state_payload.org_id != org_id {
        return json_error(StatusCode::FORBIDDEN, "State does not match session");
    }

    match state_payload.action.as_str() {
        "gh_init" => {
            let Some(code) = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return json_error(StatusCode::BAD_REQUEST, "Missing code parameter");
            };
            if !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return json_error(StatusCode::BAD_REQUEST, "Invalid code parameter");
            }

            let base_url = match github::normalize_github_url(query.github_url.as_deref()) {
                Ok(u) => u,
                Err(e) => return json_error(StatusCode::BAD_REQUEST, &e.message),
            };
            let api_url = match github::derive_github_api_url(Some(&base_url)) {
                Ok(u) => u,
                Err(e) => return json_error(StatusCode::BAD_REQUEST, &e.message),
            };
            let endpoint = format!("{api_url}/app-manifests/{code}/conversions");
            if let Err(e) = validate_outbound_url(&endpoint, false).await {
                return json_error(StatusCode::BAD_REQUEST, &e.message);
            }
            let client = match build_http_client(OAUTH_HTTP_TIMEOUT) {
                Ok(c) => c,
                Err(_) => {
                    return json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to initialize HTTP client",
                    )
                }
            };

            let resp = match client
                .post(&endpoint)
                .header(ACCEPT, "application/vnd.github+json")
                .header(header::USER_AGENT, "dogploy")
                .send()
                .await
            {
                Ok(r) => r,
                Err(_) => return json_error(StatusCode::BAD_GATEWAY, "GitHub manifest exchange failed"),
            };

            if !resp.status().is_success() {
                return json_error(StatusCode::BAD_REQUEST, "GitHub manifest exchange failed");
            }

            let data: Value = match resp.json().await {
                Ok(v) => v,
                Err(_) => {
                    return json_error(StatusCode::BAD_GATEWAY, "Invalid GitHub manifest response")
                }
            };

            let name = data
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("GitHub App");
            let app_html_url = data.get("html_url").and_then(Value::as_str);
            let app_id = data.get("id").and_then(Value::as_i64).map(|v| v as i32);
            let client_id = data.get("client_id").and_then(Value::as_str);
            let client_secret = data.get("client_secret").and_then(Value::as_str);
            let webhook_secret = data.get("webhook_secret").and_then(Value::as_str);
            let pem = data.get("pem").and_then(Value::as_str);

            let enc_client_secret = match client_secret.filter(|s| !s.is_empty()) {
                Some(s) => match state.services.cipher.encrypt(s) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed")
                    }
                },
                None => None,
            };
            let enc_webhook_secret = match webhook_secret.filter(|s| !s.is_empty()) {
                Some(s) => match state.services.cipher.encrypt(s) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed")
                    }
                },
                None => None,
            };
            let enc_pem = match pem.filter(|s| !s.is_empty()) {
                Some(s) => match state.services.cipher.encrypt(s) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed")
                    }
                },
                None => None,
            };

            let git_provider_id = generate_id();
            let github_id = generate_id();
            let now_str = Utc::now().to_rfc3339();

            let mut tx = match state.services.pool.begin().await {
                Ok(t) => t,
                Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
            };

            if sqlx::query(
                r#"
                INSERT INTO "git_provider" (
                    "gitProviderId", "name", "providerType", "createdAt",
                    "organizationId", "userId", "sharedWithOrganization"
                )
                VALUES ($1, $2, 'github'::"gitProviderType", $3, $4, $5, false)
                "#,
            )
            .bind(&git_provider_id)
            .bind(name)
            .bind(&now_str)
            .bind(&org_id)
            .bind(&session.user_id)
            .execute(&mut *tx)
            .await
            .is_err()
            {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
            }

            if sqlx::query(
                r#"
                INSERT INTO "github" (
                    "githubId", "githubAppName", "githubAppId", "githubClientId",
                    "githubClientSecret", "githubWebhookSecret", "githubPrivateKey",
                    "githubUrl", "gitProviderId"
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(&github_id)
            .bind(app_html_url)
            .bind(app_id)
            .bind(client_id)
            .bind(enc_client_secret)
            .bind(enc_webhook_secret)
            .bind(enc_pem)
            .bind(&base_url)
            .bind(&git_provider_id)
            .execute(&mut *tx)
            .await
            .is_err()
            {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
            }

            if tx.commit().await.is_err() {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
            }

            redirect_internal("/settings/git-providers", None)
        }
        "gh_setup" => {
            if state_payload.provider_id.trim().is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "Missing github provider id");
            }
            let Some(installation_id) = query
                .installation_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return json_error(StatusCode::BAD_REQUEST, "Missing installation_id");
            };

            let row = match sqlx::query(
                r#"
                SELECT gh."githubId", gp."organizationId", gp."userId"
                FROM "github" gh
                INNER JOIN "git_provider" gp ON gp."gitProviderId" = gh."gitProviderId"
                WHERE gh."githubId" = $1
                LIMIT 1
                "#,
            )
            .bind(&state_payload.provider_id)
            .fetch_optional(&state.services.pool)
            .await
            {
                Ok(Some(r)) => r,
                Ok(None) => return json_error(StatusCode::NOT_FOUND, "Github provider not found"),
                Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
            };

            let provider_org_id: String = row.get("organizationId");
            let provider_user_id: String = row.get("userId");
            if provider_org_id != org_id {
                return json_error(StatusCode::NOT_FOUND, "Github provider not found");
            }
            if !can_manage_provider_secrets(
                &session.user_id,
                &org_id,
                &perms,
                &provider_user_id,
                &provider_org_id,
            ) {
                return json_error(StatusCode::FORBIDDEN, "Forbidden");
            }

            if sqlx::query(
                r#"UPDATE "github" SET "githubInstallationId" = $1 WHERE "githubId" = $2"#,
            )
            .bind(installation_id)
            .bind(&state_payload.provider_id)
            .execute(&state.services.pool)
            .await
            .is_err()
            {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
            }

            redirect_internal("/settings/git-providers", None)
        }
        _ => json_error(StatusCode::BAD_REQUEST, "Invalid state action"),
    }
}

// ---------------------------------------------------------------------------
// 4. GET /api/providers/gitlab/authorize & GET /api/providers/gitlab/callback
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct GitlabAuthorizeQuery {
    #[serde(default, rename = "gitlabId")]
    pub gitlab_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GitlabCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default, rename = "gitlabId")]
    pub gitlab_id: Option<String>,
}

pub async fn get_gitlab_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GitlabAuthorizeQuery>,
) -> Response {
    let (session, org_id, perms) = match require_org_session_and_perms(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(gitlab_id) = query
        .gitlab_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid GitLab provider ID");
    };

    let row = match sqlx::query(
        r#"
        SELECT
            gl."gitlabId", gl."gitlabUrl", gl."application_id", gl."redirect_uri",
            gp."organizationId", gp."userId"
        FROM "gitlab" gl
        INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
        WHERE gl."gitlabId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitlab_id)
    .fetch_optional(&state.services.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Gitlab provider not found"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
    };

    let provider_org_id: String = row.get("organizationId");
    let provider_user_id: String = row.get("userId");
    if provider_org_id != org_id {
        return json_error(StatusCode::NOT_FOUND, "Gitlab provider not found");
    }
    if !can_manage_provider_secrets(
        &session.user_id,
        &org_id,
        &perms,
        &provider_user_id,
        &provider_org_id,
    ) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let gitlab_url: String = row.get("gitlabUrl");
    let application_id: Option<String> = row.get("application_id");
    let redirect_uri: Option<String> = row.get("redirect_uri");
    let (Some(app_id), Some(redir)) = (
        application_id.filter(|s| !s.trim().is_empty()),
        redirect_uri.filter(|s| !s.trim().is_empty()),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "Incomplete GitLab OAuth configuration");
    };

    let mut auth_url = match Url::parse(&format!("{}/oauth/authorize", gitlab_url.trim_end_matches('/'))) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none() => u,
        _ => return json_error(StatusCode::BAD_REQUEST, "Invalid GitLab URL"),
    };

    let state_payload = OAuthStatePayload {
        action: "gitlab_oauth".to_owned(),
        provider_id: gitlab_id.to_owned(),
        user_id: session.user_id,
        org_id,
        exp: Utc::now().timestamp() + OAUTH_STATE_TTL_SECS,
        nonce: generate_random_secret(16),
    };
    let signed_state = match sign_oauth_state(&state.services.auth, &state_payload) {
        Ok(s) => s,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign state"),
    };

    let callback_uri = format!("{redir}?gitlabId={gitlab_id}");
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &app_id)
        .append_pair("redirect_uri", &callback_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", "api read_user read_repository")
        .append_pair("state", &signed_state);

    let cookie = build_state_cookie(
        GITLAB_STATE_COOKIE,
        &signed_state,
        OAUTH_STATE_TTL_SECS,
        state.services.auth.secure_cookies,
    );
    redirect_external(auth_url.as_str(), Some(cookie))
}

pub async fn get_gitlab_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GitlabCallbackQuery>,
) -> Response {
    let Some(code) = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid code");
    };
    let Some(state_token) = query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    };

    let (session, org_id, perms) = match require_org_session_and_perms(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(state_payload) =
        verify_oauth_state(&state.services.auth, state_token, Some("gitlab_oauth"))
    else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid or expired state");
    };
    if state_payload.user_id != session.user_id || state_payload.org_id != org_id {
        return json_error(StatusCode::FORBIDDEN, "State does not match session");
    }

    let Some(cookie_state) = extract_cookie(&headers, GITLAB_STATE_COOKIE) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    };
    if !constant_time_eq_str(cookie_state, state_token) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    }

    if let Some(q_id) = query.gitlab_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if q_id != state_payload.provider_id {
            return json_error(StatusCode::BAD_REQUEST, "Provider ID mismatch");
        }
    }

    let gitlab_id = &state_payload.provider_id;
    let row = match sqlx::query(
        r#"
        SELECT
            gl."gitlabId", gl."gitlabUrl", gl."gitlabInternalUrl",
            gl."application_id", gl."secret", gl."redirect_uri",
            gp."organizationId", gp."userId"
        FROM "gitlab" gl
        INNER JOIN "git_provider" gp ON gp."gitProviderId" = gl."gitProviderId"
        WHERE gl."gitlabId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitlab_id)
    .fetch_optional(&state.services.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Gitlab provider not found"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
    };

    let provider_org_id: String = row.get("organizationId");
    let provider_user_id: String = row.get("userId");
    if provider_org_id != org_id {
        return json_error(StatusCode::NOT_FOUND, "Gitlab provider not found");
    }
    if !can_manage_provider_secrets(
        &session.user_id,
        &org_id,
        &perms,
        &provider_user_id,
        &provider_org_id,
    ) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let gitlab_url: String = row.get("gitlabUrl");
    let gitlab_internal_url: Option<String> = row.get("gitlabInternalUrl");
    let application_id: Option<String> = row.get("application_id");
    let raw_secret: Option<String> = row.get("secret");
    let redirect_uri: Option<String> = row.get("redirect_uri");

    let client_secret = match decrypt_secret_opt(&state.services.cipher, raw_secret.as_deref()) {
        Ok(Some(s)) => s,
        Ok(None) => return json_error(StatusCode::BAD_REQUEST, "GitLab secret not configured"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Secret decryption failed"),
    };
    let app_id = application_id.unwrap_or_default();
    let redir = redirect_uri.unwrap_or_default();

    let base_url = gitlab_internal_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&gitlab_url)
        .trim_end_matches('/');
    let token_url = format!("{base_url}/oauth/token");
    if let Err(e) = validate_outbound_url(&token_url, true).await {
        return json_error(StatusCode::BAD_REQUEST, &e.message);
    }
    let client = match build_http_client(OAUTH_HTTP_TIMEOUT) {
        Ok(c) => c,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to initialize HTTP client",
            )
        }
    };

    let callback_uri = format!("{redir}?gitlabId={gitlab_id}");
    let resp = match client
        .post(&token_url)
        .header(ACCEPT, "application/json")
        .form(&[
            ("client_id", app_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", callback_uri.as_str()),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "GitLab token exchange failed"),
    };

    if !resp.status().is_success() {
        return json_error(StatusCode::BAD_REQUEST, "GitLab token exchange failed");
    }

    let result: Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "Invalid GitLab token response"),
    };

    let (Some(access_token), Some(refresh_token)) = (
        result.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty()),
        result.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid code");
    };

    let enc_access = match state.services.cipher.encrypt(access_token) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"),
    };
    let enc_refresh = match state.services.cipher.encrypt(refresh_token) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"),
    };
    let expires_at: Option<i32> = result
        .get("expires_in")
        .and_then(Value::as_i64)
        .and_then(|secs| i32::try_from(Utc::now().timestamp().saturating_add(secs)).ok());

    if sqlx::query(
        r#"
        UPDATE "gitlab"
        SET "access_token" = $1, "refresh_token" = $2, "expires_at" = $3
        WHERE "gitlabId" = $4
        "#,
    )
    .bind(&enc_access)
    .bind(&enc_refresh)
    .bind(expires_at)
    .bind(gitlab_id)
    .execute(&state.services.pool)
    .await
    .is_err()
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }

    let clear_cookie = build_state_cookie(
        GITLAB_STATE_COOKIE,
        "",
        0,
        state.services.auth.secure_cookies,
    );
    redirect_internal("/settings/git-providers", Some(clear_cookie))
}

// ---------------------------------------------------------------------------
// 5. GET /api/providers/gitea/authorize & GET /api/providers/gitea/callback
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct GiteaAuthorizeQuery {
    #[serde(default, rename = "giteaId")]
    pub gitea_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GiteaCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

pub async fn get_gitea_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GiteaAuthorizeQuery>,
) -> Response {
    let (session, org_id, perms) = match require_org_session_and_perms(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(gitea_id) = query
        .gitea_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid Gitea provider ID");
    };

    let row = match sqlx::query(
        r#"
        SELECT
            gt."giteaId", gt."giteaUrl", gt."client_id", gt."redirect_uri",
            gp."organizationId", gp."userId"
        FROM "gitea" gt
        INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
        WHERE gt."giteaId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitea_id)
    .fetch_optional(&state.services.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Gitea provider not found"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
    };

    let provider_org_id: String = row.get("organizationId");
    let provider_user_id: String = row.get("userId");
    if provider_org_id != org_id {
        return json_error(StatusCode::NOT_FOUND, "Gitea provider not found");
    }
    if !can_manage_provider_secrets(
        &session.user_id,
        &org_id,
        &perms,
        &provider_user_id,
        &provider_org_id,
    ) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let gitea_url: String = row.get("giteaUrl");
    let client_id: Option<String> = row.get("client_id");
    let redirect_uri: Option<String> = row.get("redirect_uri");
    let (Some(cid), Some(redir)) = (
        client_id.filter(|s| !s.trim().is_empty()),
        redirect_uri.filter(|s| !s.trim().is_empty()),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "Incomplete Gitea OAuth configuration");
    };

    let mut auth_url =
        match Url::parse(&format!("{}/login/oauth/authorize", gitea_url.trim_end_matches('/'))) {
            Ok(u) if matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none() => u,
            _ => return json_error(StatusCode::BAD_REQUEST, "Invalid Gitea URL"),
        };

    let state_payload = OAuthStatePayload {
        action: "gitea_oauth".to_owned(),
        provider_id: gitea_id.to_owned(),
        user_id: session.user_id,
        org_id,
        exp: Utc::now().timestamp() + OAUTH_STATE_TTL_SECS,
        nonce: generate_random_secret(16),
    };
    let signed_state = match sign_oauth_state(&state.services.auth, &state_payload) {
        Ok(s) => s,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign state"),
    };

    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &cid)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redir)
        .append_pair("scope", "read:repository read:user read:organization")
        .append_pair("state", &signed_state);

    let cookie = build_state_cookie(
        GITEA_STATE_COOKIE,
        &signed_state,
        OAUTH_STATE_TTL_SECS,
        state.services.auth.secure_cookies,
    );
    redirect_external(auth_url.as_str(), Some(cookie))
}

pub async fn get_gitea_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GiteaCallbackQuery>,
) -> Response {
    let Some(code) = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid code");
    };
    let Some(state_token) = query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    };

    let (session, org_id, perms) = match require_org_session_and_perms(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(state_payload) =
        verify_oauth_state(&state.services.auth, state_token, Some("gitea_oauth"))
    else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid or expired state");
    };
    if state_payload.user_id != session.user_id || state_payload.org_id != org_id {
        return json_error(StatusCode::FORBIDDEN, "State does not match session");
    }

    let Some(cookie_state) = extract_cookie(&headers, GITEA_STATE_COOKIE) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    };
    if !constant_time_eq_str(cookie_state, state_token) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid state");
    }

    let gitea_id = &state_payload.provider_id;
    let row = match sqlx::query(
        r#"
        SELECT
            gt."giteaId", gt."giteaUrl", gt."giteaInternalUrl",
            gt."client_id", gt."client_secret", gt."redirect_uri",
            gp."organizationId", gp."userId"
        FROM "gitea" gt
        INNER JOIN "git_provider" gp ON gp."gitProviderId" = gt."gitProviderId"
        WHERE gt."giteaId" = $1
        LIMIT 1
        "#,
    )
    .bind(gitea_id)
    .fetch_optional(&state.services.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Gitea provider not found"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
    };

    let provider_org_id: String = row.get("organizationId");
    let provider_user_id: String = row.get("userId");
    if provider_org_id != org_id {
        return json_error(StatusCode::NOT_FOUND, "Gitea provider not found");
    }
    if !can_manage_provider_secrets(
        &session.user_id,
        &org_id,
        &perms,
        &provider_user_id,
        &provider_org_id,
    ) {
        return json_error(StatusCode::FORBIDDEN, "Forbidden");
    }

    let gitea_url: String = row.get("giteaUrl");
    let gitea_internal_url: Option<String> = row.get("giteaInternalUrl");
    let client_id: Option<String> = row.get("client_id");
    let raw_secret: Option<String> = row.get("client_secret");
    let redirect_uri: Option<String> = row.get("redirect_uri");

    let client_secret = match decrypt_secret_opt(&state.services.cipher, raw_secret.as_deref()) {
        Ok(Some(s)) => s,
        Ok(None) => return json_error(StatusCode::BAD_REQUEST, "Gitea secret not configured"),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Secret decryption failed"),
    };
    let cid = client_id.unwrap_or_default();
    let redir = redirect_uri.unwrap_or_default();

    let base_url = gitea_internal_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&gitea_url)
        .trim_end_matches('/');
    let token_url = format!("{base_url}/login/oauth/access_token");
    if let Err(e) = validate_outbound_url(&token_url, true).await {
        return json_error(StatusCode::BAD_REQUEST, &e.message);
    }
    let client = match build_http_client(OAUTH_HTTP_TIMEOUT) {
        Ok(c) => c,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to initialize HTTP client",
            )
        }
    };

    let resp = match client
        .post(&token_url)
        .header(ACCEPT, "application/json")
        .form(&[
            ("client_id", cid.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redir.as_str()),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "Gitea token exchange failed"),
    };

    if !resp.status().is_success() {
        return json_error(StatusCode::BAD_REQUEST, "Gitea token exchange failed");
    }

    let result: Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_GATEWAY, "Invalid Gitea token response"),
    };

    let Some(access_token) = result
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_error(StatusCode::BAD_REQUEST, "No access token received");
    };

    let enc_access = match state.services.cipher.encrypt(access_token) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"),
    };
    let enc_refresh = match result
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(rt) => match state.services.cipher.encrypt(rt) {
            Ok(v) => Some(v),
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"),
        },
        None => None,
    };

    let now_ts = Utc::now().timestamp();
    let expires_at: Option<i32> = result
        .get("expires_in")
        .and_then(Value::as_i64)
        .and_then(|secs| i32::try_from(now_ts.saturating_add(secs)).ok());

    if let Err(err) = sqlx::query(
        r#"
        UPDATE "gitea"
        SET "access_token" = $1,
            "refresh_token" = COALESCE($2, "refresh_token"),
            "expires_at" = $3
        WHERE "giteaId" = $4
        "#,
    )
    .bind(&enc_access)
    .bind(&enc_refresh)
    .bind(expires_at)
    .bind(gitea_id)
    .execute(&state.services.pool)
    .await
    {
        tracing::error!(error = %err, "database error updating gitea oauth tokens");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }

    let clear_cookie = build_state_cookie(
        GITEA_STATE_COOKIE,
        "",
        0,
        state.services.auth.secure_cookies,
    );
    redirect_internal("/settings/git-providers?connected=true", Some(clear_cookie))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_and_watch_paths_match_expected_files() {
        assert!(should_deploy(None, &[]));
        assert!(should_deploy(Some(&[]), &[]));
        assert!(!should_deploy(Some(&["src/**".to_owned()]), &[]));
        assert!(should_deploy(
            Some(&["apps/web/**".to_owned()]),
            &["apps/web/src/main.rs".to_owned()]
        ));
        assert!(!should_deploy(
            Some(&["apps/web/**".to_owned()]),
            &["apps/api/src/main.rs".to_owned()]
        ));
        assert!(should_deploy(
            Some(&["*.toml".to_owned()]),
            &["Cargo.toml".to_owned()]
        ));
        assert!(!should_deploy(
            Some(&["*.toml".to_owned()]),
            &["crates/a/Cargo.toml".to_owned()]
        ));
    }

    #[test]
    fn trigger_tags_matching() {
        assert!(matches_trigger_tags("v1.0.0", None));
        assert!(matches_trigger_tags("v1.0.0", Some(&["v*".to_owned()])));
        assert!(!matches_trigger_tags("release-1", Some(&["v*".to_owned()])));
    }
}
