use std::fmt;
use std::fs;

use crate::CryptoError;

pub const HARDCODED_LEGACY_SECRET: &str = "better-auth-secret-123456789";

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecrets {
    pub better_auth_secret: String,
    pub encryption_secret: Option<String>,
    pub allow_legacy_decrypt: bool,
}

impl fmt::Debug for ResolvedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecrets")
            .field("better_auth_secret", &"[REDACTED]")
            .field(
                "encryption_secret",
                &self.encryption_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_legacy_decrypt", &self.allow_legacy_decrypt)
            .finish()
    }
}

fn resolve_optional_secret(
    lookup: &impl Fn(&str) -> Option<String>,
    value_var: &'static str,
    file_var: &'static str,
) -> Result<Option<String>, CryptoError> {
    if let Some(raw) = lookup(value_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
        }
    }

    if let Some(raw_path) = lookup(file_var) {
        let path = raw_path.trim();
        if !path.is_empty() {
            let content =
                fs::read_to_string(path).map_err(|_| CryptoError::SecretFileRead { name: file_var })?;
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_owned()));
            }
        }
    }

    Ok(None)
}

pub fn resolve_secrets(
    lookup: impl Fn(&str) -> Option<String>,
    allow_legacy_decrypt: bool,
) -> Result<ResolvedSecrets, CryptoError> {
    let better_auth_secret =
        resolve_optional_secret(&lookup, "BETTER_AUTH_SECRET", "BETTER_AUTH_SECRET_FILE")?
            .ok_or(CryptoError::InsecureOrMissingAuthSecret)?;

    if better_auth_secret == HARDCODED_LEGACY_SECRET {
        return Err(CryptoError::InsecureOrMissingAuthSecret);
    }

    let encryption_secret =
        resolve_optional_secret(&lookup, "ENCRYPTION_KEY", "ENCRYPTION_KEY_FILE")?;

    Ok(ResolvedSecrets {
        better_auth_secret,
        encryption_secret,
        allow_legacy_decrypt,
    })
}
