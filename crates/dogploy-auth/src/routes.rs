//! Axum routes implementing Dokploy's `/api/auth` endpoints.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::cookie::{
    build_clear_session_cookie, build_set_session_cookie, extract_cookie_value, validate_secret,
    verify_signed_cookie, SESSION_COOKIE_NAME,
};
use crate::password::{is_strong_password, MAX_PASSWORD_BYTES, STRONG_PASSWORD_MESSAGE};
use crate::store::{
    delete_session_by_token, find_session_by_token, list_user_organizations,
    set_active_organization, sign_in_with_email, sign_up_first_owner, ResolvedSessionRecord,
};
use crate::{AuthError, AuthState};

/// Returns an Axum router serving `better-auth` endpoints, to be nested at `/api/auth`.
pub fn auth_router(state: Arc<AuthState>) -> Router {
    Router::new()
        .route("/get-session", get(get_session))
        .route("/sign-in/email", post(sign_in_email))
        .route("/sign-up/email", post(sign_up_email))
        .route("/sign-out", post(sign_out))
        .route("/organization/list", get(list_organizations))
        .route("/organization/set-active", post(set_active_org))
        .route("/error", get(auth_error))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignInEmailRequest {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignUpEmailRequest {
    email: String,
    password: String,
    name: String,
    #[serde(default)]
    last_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetActiveOrgRequest {
    organization_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorQuery {
    error: Option<String>,
    error_description: Option<String>,
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "code": code,
            "message": message,
        })),
    )
        .into_response()
}

fn map_auth_error(err: AuthError) -> Response {
    match err {
        AuthError::InsecureSecret => {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "AUTH_MISCONFIGURED", "Auth service is misconfigured")
        }
        AuthError::RegistrationDisabled => {
            error_response(StatusCode::FORBIDDEN, "REGISTRATION_DISABLED", "Admin is already created")
        }
        AuthError::SsoEnforced => error_response(
            StatusCode::FORBIDDEN,
            "SSO_ENFORCED",
            "SSO is enforced. Direct password, social, and passkey sign-in are disabled.",
        ),
        AuthError::InvalidCredentials => {
            error_response(StatusCode::UNAUTHORIZED, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
        }
        AuthError::AccountDisabled => {
            error_response(StatusCode::FORBIDDEN, "ACCOUNT_DISABLED", "This account is deactivated or banned")
        }
        AuthError::EmailAlreadyExists => {
            error_response(StatusCode::CONFLICT, "USER_ALREADY_EXISTS", "User already exists")
        }
        AuthError::Unauthorized => {
            error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Authentication required")
        }
        AuthError::Forbidden => {
            error_response(StatusCode::FORBIDDEN, "FORBIDDEN", "You do not have access to this organization")
        }
        AuthError::PasswordTooLong => error_response(
            StatusCode::BAD_REQUEST,
            "PASSWORD_TOO_LONG",
            "Password must be at most 72 bytes",
        ),
        AuthError::PasswordHash | AuthError::Db(_) => {
            tracing::error!(error = %err, "auth operation failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Authentication request failed")
        }
    }
}

pub fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_ascii_lowercase();
    if email.contains(char::is_whitespace) {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if domain.contains('@')
        || local.is_empty()
        || domain.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain.contains('.')
    {
        return None;
    }
    Some(email)
}

fn valid_ip(raw: &str) -> Option<String> {
    raw.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn client_ip(
    headers: &HeaderMap,
    connect_addr: Option<SocketAddr>,
    trust_proxy: bool,
) -> Option<String> {
    if trust_proxy {
        let forwarded = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.split(',').find_map(valid_ip));
        let real_ip = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(valid_ip);
        forwarded
            .or(real_ip)
            .or_else(|| connect_addr.map(|addr| addr.ip().to_string()))
    } else {
        connect_addr.map(|addr| addr.ip().to_string())
    }
}

fn client_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn resolve_cookie_session(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<Option<ResolvedSessionRecord>, AuthError> {
    validate_secret(state.secret())?;
    let Some(raw_cookie) = extract_cookie_value(headers, SESSION_COOKIE_NAME) else {
        return Ok(None);
    };
    let Some(token) = verify_signed_cookie(raw_cookie, state.secret()) else {
        return Ok(None);
    };
    find_session_by_token(&state.pool, &token).await
}

fn attach_set_cookie(mut response: Response, cookie: String) -> Response {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn get_session(State(state): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    match resolve_cookie_session(&state, &headers).await {
        Ok(Some(record)) => (StatusCode::OK, Json(record.payload)).into_response(),
        Ok(None) => (StatusCode::OK, Json(serde_json::Value::Null)).into_response(),
        Err(err) => map_auth_error(err),
    }
}

async fn sign_in_email(
    State(state): State<Arc<AuthState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<SignInEmailRequest>,
) -> Response {
    if let Err(err) = validate_secret(state.secret()) {
        return map_auth_error(err);
    }
    let Some(email) = normalize_email(&body.email) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "INVALID_EMAIL_OR_PASSWORD",
            "Invalid email or password",
        );
    };
    let peer_addr = connect_info.map(|Extension(info)| info.0);
    let ip = client_ip(&headers, peer_addr, state.trust_proxy);
    let ua = client_user_agent(&headers);

    match sign_in_with_email(&state.pool, &email, body.password, ip.as_deref(), ua.as_deref()).await {
        Ok(created) => {
            let cookie = build_set_session_cookie(&created.token, state.secret(), state.secure_cookies);
            let res = (
                StatusCode::OK,
                Json(json!({
                    "redirect": false,
                    "token": created.token,
                    "user": created.user,
                })),
            )
                .into_response();
            attach_set_cookie(res, cookie)
        }
        Err(err) => map_auth_error(err),
    }
}

async fn sign_up_email(
    State(state): State<Arc<AuthState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<SignUpEmailRequest>,
) -> Response {
    if let Err(err) = validate_secret(state.secret()) {
        return map_auth_error(err);
    }
    let Some(email) = normalize_email(&body.email) else {
        return error_response(StatusCode::BAD_REQUEST, "INVALID_EMAIL", "Email must be a valid email");
    };
    let name = body.name.trim();
    if name.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "INVALID_NAME", "First name is required");
    }
    if body.password.len() > MAX_PASSWORD_BYTES {
        return error_response(
            StatusCode::BAD_REQUEST,
            "PASSWORD_TOO_LONG",
            "Password must be at most 72 bytes",
        );
    }
    if !is_strong_password(&body.password) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "PASSWORD_TOO_WEAK",
            STRONG_PASSWORD_MESSAGE,
        );
    }

    let peer_addr = connect_info.map(|Extension(info)| info.0);
    let ip = client_ip(&headers, peer_addr, state.trust_proxy);
    let ua = client_user_agent(&headers);
    let last_name = body.last_name.trim();

    match sign_up_first_owner(
        &state.pool,
        &email,
        body.password,
        name,
        last_name,
        ip.as_deref(),
        ua.as_deref(),
    )
    .await
    {
        Ok(created) => {
            let cookie = build_set_session_cookie(&created.token, state.secret(), state.secure_cookies);
            let res = (
                StatusCode::OK,
                Json(json!({
                    "token": created.token,
                    "user": created.user,
                })),
            )
                .into_response();
            attach_set_cookie(res, cookie)
        }
        Err(err) => map_auth_error(err),
    }
}

async fn sign_out(State(state): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    if let Err(err) = validate_secret(state.secret()) {
        return map_auth_error(err);
    }
    if let Some(raw_cookie) = extract_cookie_value(&headers, SESSION_COOKIE_NAME) {
        if let Some(token) = verify_signed_cookie(raw_cookie, state.secret()) {
            if let Err(err) = delete_session_by_token(&state.pool, &token).await {
                return map_auth_error(err);
            }
        }
    }
    let cookie = build_clear_session_cookie(state.secure_cookies);
    let res = (StatusCode::OK, Json(json!({ "success": true }))).into_response();
    attach_set_cookie(res, cookie)
}

async fn list_organizations(State(state): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let record = match resolve_cookie_session(&state, &headers).await {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Authentication required"),
        Err(err) => return map_auth_error(err),
    };

    match list_user_organizations(&state.pool, &record.auth_session.user_id).await {
        Ok(orgs) => (StatusCode::OK, Json(orgs)).into_response(),
        Err(err) => map_auth_error(err),
    }
}

async fn set_active_org(
    State(state): State<Arc<AuthState>>,
    headers: HeaderMap,
    Json(body): Json<SetActiveOrgRequest>,
) -> Response {
    let record = match resolve_cookie_session(&state, &headers).await {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Authentication required"),
        Err(err) => return map_auth_error(err),
    };

    let org_id = body
        .organization_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match set_active_organization(
        &state.pool,
        &record.auth_session.session_id,
        &record.auth_session.user_id,
        org_id,
    )
    .await
    {
        Ok(Some(org)) => (StatusCode::OK, Json(org)).into_response(),
        Ok(None) => (StatusCode::OK, Json(serde_json::Value::Null)).into_response(),
        Err(err) => map_auth_error(err),
    }
}

async fn auth_error(Query(query): Query<ErrorQuery>) -> Response {
    let error = query.error.unwrap_or_else(|| "unknown".to_owned());
    let description = query
        .error_description
        .unwrap_or_else(|| "Authentication error".to_owned());
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response()
}
