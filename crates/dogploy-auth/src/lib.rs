//! Authentication and session compatibility layer for `better-auth` 1.6.23.

mod cookie;
mod password;
mod routes;
mod store;

use std::fmt;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use dogploy_db::PgPool;
use thiserror::Error;

pub use cookie::{sign_session_token, verify_signed_cookie, SESSION_COOKIE_NAME};
pub use password::{hash_password, verify_password};
pub use routes::auth_router;

use cookie::{extract_cookie_value, validate_secret};
use store::{find_session_by_api_key, find_session_by_token};

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("auth secret must not be empty or equal to the legacy hardcoded default")]
    InsecureSecret,
    #[error("password hashing failed")]
    PasswordHash,
    #[error("invalid email or password")]
    InvalidCredentials,
    #[error("registration is disabled")]
    RegistrationDisabled,
    #[error("SSO is enforced")]
    SsoEnforced,
    #[error("account is disabled")]
    AccountDisabled,
    #[error("email already exists")]
    EmailAlreadyExists,
    #[error("forbidden")]
    Forbidden,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSession {
    pub session_id: String,
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub active_organization_id: Option<String>,
    pub two_factor_enabled: bool,
    pub expires_at: DateTime<Utc>,
}

/// Shared state for auth middleware and `/api/auth` routes.
///
/// Prefer [`AuthState::new`] to reject empty or legacy default secrets at startup;
/// `resolve_session` and auth handlers also re-validate `secret` and fail closed.
#[derive(Clone)]
pub struct AuthState {
    pub pool: PgPool,
    pub secret: String,
    pub secure_cookies: bool,
    pub trust_proxy: bool,
}

impl fmt::Debug for AuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthState")
            .field("pool", &"[PgPool]")
            .field("secret", &"[REDACTED]")
            .field("secure_cookies", &self.secure_cookies)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

impl AuthState {
    /// Creates an [`AuthState`] after validating that `secret` is non-empty and
    /// not equal to [`dogploy_crypto::HARDCODED_LEGACY_SECRET`].
    pub fn new(
        pool: PgPool,
        secret: impl Into<String>,
        secure_cookies: bool,
    ) -> Result<Self, AuthError> {
        let secret = secret.into();
        validate_secret(&secret)?;
        Ok(Self {
            pool,
            secret,
            secure_cookies,
            trust_proxy: false,
        })
    }

    /// Configures whether proxy headers (`x-forwarded-for`, `x-real-ip`) are
    /// trusted when deriving client IP addresses for new auth sessions.
    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }
}

/// Resolves the authenticated session from either an `x-api-key` header or a
/// signed `better-auth.session_token` cookie, enforcing `expires_at > now()`.
pub async fn resolve_session(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<Option<AuthSession>, AuthError> {
    validate_secret(&state.secret)?;

    if let Some(raw_header) = headers.get("x-api-key") {
        let Ok(api_key) = raw_header.to_str() else {
            return Ok(None);
        };
        return find_session_by_api_key(&state.pool, api_key.trim()).await;
    }

    let Some(raw_cookie) = extract_cookie_value(headers, SESSION_COOKIE_NAME) else {
        return Ok(None);
    };
    let Some(token) = verify_signed_cookie(raw_cookie, &state.secret) else {
        return Ok(None);
    };

    Ok(find_session_by_token(&state.pool, &token)
        .await?
        .map(|record| record.auth_session))
}
