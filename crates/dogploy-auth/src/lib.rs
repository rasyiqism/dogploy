//! Authentication and session compatibility layer for `better-auth` 1.6.23.

mod cookie;
pub mod password;
pub mod permissions;
pub mod routes;
mod store;

use std::fmt;

use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use dogploy_db::PgPool;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

pub use cookie::{hash_api_key, sign_session_token, verify_signed_cookie, SESSION_COOKIE_NAME};
pub use password::{hash_password, verify_password, MAX_PASSWORD_BYTES};
pub use permissions::{
    can_access_environment, can_access_project, can_access_server, can_manage_ssh_keys,
    is_admin_or_owner, load_member_permissions, require_org_session, MemberPermissions,
};
pub use routes::auth_router;

use cookie::{extract_cookie_value, validate_secret};
use store::{find_session_by_api_key, find_session_by_token};

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("auth secret must not be empty or equal to the legacy hardcoded default")]
    InsecureSecret,
    #[error("password must be at most {MAX_PASSWORD_BYTES} bytes")]
    PasswordTooLong,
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
    #[error("unauthorized")]
    Unauthorized,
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
    secret: String,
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

    pub(crate) fn secret(&self) -> &str {
        &self.secret
    }

    /// Signs a raw session token using this state's configured auth secret.
    pub fn sign_token(&self, token: &str) -> String {
        sign_session_token(token, &self.secret)
    }

    fn connect_token_signature_bytes(&self, body: &str, private_key: &str) -> [u8; 16] {
        type HmacSha256 = Hmac<Sha256>;
        let mut key_mac =
            HmacSha256::new_from_slice(self.secret.as_bytes()).expect("HMAC accepts any key size");
        key_mac.update(b"server-connect:");
        key_mac.update(private_key.as_bytes());
        let signing_key = key_mac.finalize().into_bytes();

        let mut body_mac =
            HmacSha256::new_from_slice(&signing_key).expect("HMAC accepts any key size");
        body_mac.update(body.as_bytes());
        let digest = body_mac.finalize().into_bytes();
        digest[..16].try_into().expect("16-byte truncated digest")
    }

    /// Computes the upstream-compatible connect-token HMAC signature:
    /// `base64url(HMAC-SHA256(HMAC-SHA256(secret, "server-connect:" + privateKey), body)[0..16])`.
    ///
    /// Keeps `AuthState.secret` encapsulated and never exposes raw secret bytes.
    pub fn connect_token_signature(&self, body: &str, private_key: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.connect_token_signature_bytes(body, private_key))
    }

    /// Verifies a connect-token signature in constant time.
    pub fn verify_connect_token_signature(
        &self,
        body: &str,
        private_key: &str,
        signature: &str,
    ) -> bool {
        let Ok(received) = URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        if received.len() != 16 {
            return false;
        }
        let expected = self.connect_token_signature_bytes(body, private_key);
        type HmacSha256 = Hmac<Sha256>;
        // Compare via HMAC verify_slice on the exact truncated bytes for constant-time equality.
        let mut cmp = HmacSha256::new_from_slice(&expected).expect("HMAC accepts any key size");
        let mut received_mac =
            HmacSha256::new_from_slice(&received).expect("HMAC accepts any key size");
        cmp.update(b"ct-eq");
        received_mac.update(b"ct-eq");
        let tag = received_mac.finalize().into_bytes();
        cmp.verify_slice(&tag).is_ok()
    }

    /// Computes a domain-separated HMAC-SHA256 signature (`base64url` no-pad) for OAuth/setup `state` tokens.
    pub fn oauth_state_signature(&self, payload: &str) -> String {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac =
            HmacSha256::new_from_slice(self.secret.as_bytes()).expect("HMAC accepts any key size");
        mac.update(b"oauth-state:");
        mac.update(payload.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    /// Verifies an OAuth/setup `state` token signature in constant time.
    pub fn verify_oauth_state_signature(&self, payload: &str, signature: &str) -> bool {
        let Ok(received) = URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        if received.len() != 32 {
            return false;
        }
        type HmacSha256 = Hmac<Sha256>;
        let mut mac =
            HmacSha256::new_from_slice(self.secret.as_bytes()).expect("HMAC accepts any key size");
        mac.update(b"oauth-state:");
        mac.update(payload.as_bytes());
        mac.verify_slice(&received).is_ok()
    }
}

/// Resolves the authenticated session from either an `x-api-key` header or a
/// signed `better-auth.session_token` cookie, enforcing `expires_at > now()`.
pub async fn resolve_session(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<Option<AuthSession>, AuthError> {
    validate_secret(state.secret())?;

    if let Some(raw_header) = headers.get("x-api-key") {
        let Ok(api_key) = raw_header.to_str() else {
            return Ok(None);
        };
        return find_session_by_api_key(&state.pool, api_key.trim()).await;
    }

    let Some(raw_cookie) = extract_cookie_value(headers, SESSION_COOKIE_NAME) else {
        return Ok(None);
    };
    let Some(token) = verify_signed_cookie(raw_cookie, state.secret()) else {
        return Ok(None);
    };

    Ok(find_session_by_token(&state.pool, &token)
        .await?
        .map(|record| record.auth_session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dogploy_crypto::HARDCODED_LEGACY_SECRET;

    #[tokio::test]
    async fn resolve_session_rejects_mutated_legacy_secret() {
        let pool = PgPool::connect_lazy("postgres://dogploy:pass@127.0.0.1:5432/dogploy")
            .expect("lazy pool");
        let bad_state = AuthState {
            pool,
            secret: HARDCODED_LEGACY_SECRET.to_owned(),
            secure_cookies: false,
            trust_proxy: false,
        };
        let err = resolve_session(&bad_state, &HeaderMap::new()).await;
        assert!(matches!(err, Err(AuthError::InsecureSecret)));
    }
}
