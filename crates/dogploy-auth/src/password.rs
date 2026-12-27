//! bcrypt password hashing and policy validation matching Dokploy's better-auth setup.

use crate::AuthError;

/// bcrypt cost factor configured in Dokploy's `better-auth` `emailAndPassword.password`.
pub const BCRYPT_COST: u32 = 10;

/// Maximum password length in bytes accepted by bcrypt.
pub const MAX_PASSWORD_BYTES: usize = 72;

/// Precomputed cost-10 dummy hash used to equalize timing when an email is absent.
const DUMMY_BCRYPT_HASH: &str = "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

pub const STRONG_PASSWORD_MESSAGE: &str =
    "Password must be at least 8 characters and include an uppercase letter, a lowercase letter, a number and a special character";

/// Hashes a plaintext password with bcrypt cost `10`.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::PasswordTooLong);
    }
    bcrypt::hash(password, BCRYPT_COST).map_err(|_| AuthError::PasswordHash)
}

/// Verifies a plaintext password against a bcrypt hash (`$2a$`, `$2b$`, or `$2y$`).
pub fn verify_password(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

/// Runs a dummy bcrypt comparison to avoid timing leaks on unknown accounts.
pub(crate) fn dummy_verify_password(password: &str) {
    let _ = bcrypt::verify(password, DUMMY_BCRYPT_HASH);
}

/// Matches Dokploy's `STRONG_PASSWORD_REGEX` and bcrypt's 72-byte limit:
/// `/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/`.
pub(crate) fn is_strong_password(password: &str) -> bool {
    password.chars().count() >= 8
        && password.len() <= MAX_PASSWORD_BYTES
        && password.chars().any(|c| c.is_ascii_lowercase())
        && password.chars().any(|c| c.is_ascii_uppercase())
        && password.chars().any(|c| c.is_ascii_digit())
        && password.chars().any(|c| !c.is_ascii_alphanumeric())
}
