use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;

use crate::secrets::{validate_auth_secret, validate_encryption_secret};
use crate::{CryptoError, ResolvedSecrets, HARDCODED_LEGACY_SECRET};

pub const ENCRYPTION_PREFIX: &str = "enc:v1:";

const KEY_DERIVATION_INFO: &[u8] = b"dokploy:db-encryption:v1";
const KEY_LENGTH: usize = 32;
const IV_LENGTH: usize = 12;
const AUTH_TAG_LENGTH: usize = 16;

type HmacSha256 = Hmac<Sha256>;

pub struct FieldCipher {
    primary_key: [u8; KEY_LENGTH],
    decryption_keys: Vec<[u8; KEY_LENGTH]>,
}

impl fmt::Debug for FieldCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldCipher")
            .field("decryption_key_count", &self.decryption_keys.len())
            .finish()
    }
}

impl FieldCipher {
    pub fn new(
        secrets: &ResolvedSecrets,
        backup_key_path: Option<&Path>,
    ) -> Result<Self, CryptoError> {
        validate_auth_secret(&secrets.better_auth_secret)?;
        if let Some(encryption_secret) = &secrets.encryption_secret {
            validate_encryption_secret(encryption_secret)?;
        }

        let auth_key = Self::derive_key(&secrets.better_auth_secret);
        let primary_key = match &secrets.encryption_secret {
            Some(encryption_secret) => Self::derive_key(encryption_secret),
            None => auth_key,
        };

        let mut decryption_keys = vec![primary_key];
        if secrets.encryption_secret.is_some() && !decryption_keys.contains(&auth_key) {
            decryption_keys.push(auth_key);
        }

        if let Some(path) = backup_key_path {
            for key in load_backup_keys(path)? {
                if !decryption_keys.contains(&key) {
                    decryption_keys.push(key);
                }
            }
        }

        if secrets.allow_legacy_decrypt {
            let legacy_key = Self::derive_key(HARDCODED_LEGACY_SECRET);
            if !decryption_keys.contains(&legacy_key) {
                decryption_keys.push(legacy_key);
            }
        }

        Ok(Self {
            primary_key,
            decryption_keys,
        })
    }

    pub fn derive_key(secret: &str) -> [u8; KEY_LENGTH] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(KEY_DERIVATION_INFO);
        mac.finalize().into_bytes().into()
    }

    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ENCRYPTION_PREFIX)
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String, CryptoError> {
        if plaintext.is_empty() || Self::is_encrypted(plaintext) {
            return Ok(plaintext.to_owned());
        }

        let mut iv = [0u8; IV_LENGTH];
        OsRng.fill_bytes(&mut iv);

        let cipher =
            Aes256Gcm::new_from_slice(&self.primary_key).map_err(|_| CryptoError::EncryptFailed)?;
        let mut buffer = plaintext.as_bytes().to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buffer)
            .map_err(|_| CryptoError::EncryptFailed)?;

        let mut payload = Vec::with_capacity(IV_LENGTH + AUTH_TAG_LENGTH + buffer.len());
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(tag.as_slice());
        payload.extend_from_slice(&buffer);

        Ok(format!("{ENCRYPTION_PREFIX}{}", STANDARD.encode(payload)))
    }

    pub fn decrypt(&self, value: &str) -> Result<String, CryptoError> {
        if value.is_empty() || !Self::is_encrypted(value) {
            return Ok(value.to_owned());
        }

        let encoded = &value[ENCRYPTION_PREFIX.len()..];
        let payload = STANDARD
            .decode(encoded)
            .map_err(|_| CryptoError::DecryptFailed)?;
        if payload.len() < IV_LENGTH + AUTH_TAG_LENGTH {
            return Err(CryptoError::DecryptFailed);
        }

        let (iv, rest) = payload.split_at(IV_LENGTH);
        let (tag, ciphertext) = rest.split_at(AUTH_TAG_LENGTH);
        let nonce = Nonce::from_slice(iv);
        let auth_tag = Tag::from_slice(tag);

        for key in &self.decryption_keys {
            let Ok(cipher) = Aes256Gcm::new_from_slice(key) else {
                continue;
            };
            let mut buffer = ciphertext.to_vec();
            if cipher
                .decrypt_in_place_detached(nonce, b"", &mut buffer, auth_tag)
                .is_ok()
            {
                return String::from_utf8(buffer).map_err(|_| CryptoError::DecryptFailed);
            }
        }

        Err(CryptoError::DecryptFailed)
    }
}

fn load_backup_keys(path: &Path) -> Result<Vec<[u8; KEY_LENGTH]>, CryptoError> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(CryptoError::BackupKeyRead),
    };

    let mut keys = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Ok(decoded) = hex::decode(trimmed) else {
            continue;
        };
        let Ok(key) = <[u8; KEY_LENGTH]>::try_from(decoded.as_slice()) else {
            continue;
        };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    Ok(keys)
}
