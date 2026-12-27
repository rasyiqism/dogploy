//! Encryption and secret management compatible with Dokploy `enc:v1:` format.

mod cipher;
mod secrets;

use thiserror::Error;

pub use cipher::{FieldCipher, ENCRYPTION_PREFIX};
pub use secrets::{resolve_secrets, ResolvedSecrets, HARDCODED_LEGACY_SECRET};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error(
        "BETTER_AUTH_SECRET or BETTER_AUTH_SECRET_FILE must be set to a non-empty value other than the legacy hardcoded default"
    )]
    InsecureOrMissingAuthSecret,
    #[error(
        "ENCRYPTION_KEY or ENCRYPTION_KEY_FILE must not be empty or equal to the legacy hardcoded default"
    )]
    InsecureEncryptionKey,
    #[error("failed to read secret from {name}")]
    SecretFileRead { name: &'static str },
    #[error("failed to read backup encryption key file")]
    BackupKeyRead,
    #[error("failed to encrypt value")]
    EncryptFailed,
    #[error(
        "failed to decrypt a stored secret; ENCRYPTION_KEY or BETTER_AUTH_SECRET may have changed"
    )]
    DecryptFailed,
}
