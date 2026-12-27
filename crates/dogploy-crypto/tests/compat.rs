use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dogploy_crypto::{
    resolve_secrets, CryptoError, FieldCipher, ResolvedSecrets, ENCRYPTION_PREFIX,
    HARDCODED_LEGACY_SECRET,
};

const NODE_PRIMARY_FIXTURE: &str =
    "enc:v1:AAECAwQFBgcICQoLqE1l4N5Cyi1Ecj3g+U6wkEL9r/PHqT+0A78J3wnhrF1ece5v26xrSKlTebM=";
const NODE_PRIMARY_KEY_HEX: &str =
    "730e2b0de42bfc2e79e161859f2ac0db49725c76cba3b69d42a48433a8d2831a";
const NODE_LEGACY_FIXTURE: &str =
    "enc:v1:Dw4NDAsKCQgHBgUEvjJKc4qy7/wEWzZjnLW7QeeLpCM2KCwSBVanIoxcanmoB2ZB1EVvgMqDdwUJ";
const NODE_BACKUP_KEY_HEX: &str =
    "fd6c43ce589d96abc668648b16eb2ecd68d23fe4f77b76cf8ba95486e0fea301";
const NODE_BACKUP_FIXTURE: &str =
    "enc:v1:oKGio6Slpqeoqaqre5FTkc52uCfxcX1OwS3irYvMTDYJ5u0BEUJPEtJRwdBSCrRcxcqQxQ==";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_file_path(label: &str) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "dogploy-crypto-test-{}-{}-{}",
        std::process::id(),
        seq,
        label
    ))
}

fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |key| map.get(key).cloned()
}

fn secrets_with(auth: &str, enc: Option<&str>, allow_legacy: bool) -> ResolvedSecrets {
    ResolvedSecrets {
        better_auth_secret: auth.to_string(),
        encryption_secret: enc.map(ToOwned::to_owned),
        allow_legacy_decrypt: allow_legacy,
    }
}

#[test]
fn test_roundtrip_encrypt_decrypt() {
    let secrets = secrets_with("primary-auth-secret", None, false);
    let cipher = FieldCipher::new(&secrets, None).expect("cipher init");

    let plaintext = "postgres://user:pass@localhost:5432/app";
    let encrypted = cipher.encrypt(plaintext).expect("encrypt");
    assert!(FieldCipher::is_encrypted(&encrypted));
    assert!(encrypted.starts_with(ENCRYPTION_PREFIX));
    assert_ne!(encrypted, plaintext);

    let second = cipher.encrypt(plaintext).expect("encrypt second");
    assert_ne!(encrypted, second, "fresh random IV should vary ciphertext");

    assert_eq!(cipher.decrypt(&encrypted).expect("decrypt"), plaintext);
    assert_eq!(
        cipher.encrypt(&encrypted).expect("already encrypted"),
        encrypted
    );
}

#[test]
fn test_decrypt_node_fixture_matches_upstream() {
    assert_eq!(
        hex::encode(FieldCipher::derive_key("test-secret")),
        NODE_PRIMARY_KEY_HEX
    );

    let secrets = secrets_with("test-secret", None, false);
    let cipher = FieldCipher::new(&secrets, None).expect("cipher init");
    let decrypted = cipher.decrypt(NODE_PRIMARY_FIXTURE).expect("decrypt fixture");
    assert_eq!(decrypted, "super-secret-value-from-node");
}

#[test]
fn test_fallback_to_auth_secret_when_encryption_key_rotated() {
    let old_cipher =
        FieldCipher::new(&secrets_with("test-secret", None, false), None).expect("old cipher");
    let old_ciphertext = old_cipher.encrypt("token-before-rotation").expect("encrypt");

    let rotated_cipher = FieldCipher::new(
        &secrets_with("test-secret", Some("dedicated-encryption-key"), false),
        None,
    )
    .expect("rotated cipher");

    assert_eq!(
        rotated_cipher
            .decrypt(&old_ciphertext)
            .expect("decrypt via auth secret fallback"),
        "token-before-rotation"
    );

    let new_ciphertext = rotated_cipher.encrypt("token-after-rotation").expect("encrypt");
    assert_eq!(
        rotated_cipher.decrypt(&new_ciphertext).expect("decrypt new"),
        "token-after-rotation"
    );
    assert!(matches!(
        old_cipher.decrypt(&new_ciphertext),
        Err(CryptoError::DecryptFailed)
    ));
}

#[test]
fn test_legacy_secret_decrypt_only_when_enabled() {
    let disabled = FieldCipher::new(&secrets_with("modern-secret", None, false), None)
        .expect("cipher disabled");
    assert!(matches!(
        disabled.decrypt(NODE_LEGACY_FIXTURE),
        Err(CryptoError::DecryptFailed)
    ));

    let enabled = FieldCipher::new(&secrets_with("modern-secret", None, true), None)
        .expect("cipher enabled");
    assert_eq!(
        enabled.decrypt(NODE_LEGACY_FIXTURE).expect("decrypt legacy"),
        "legacy-secret-value-from-node"
    );
}

#[test]
fn test_resolve_secrets_rejects_missing_or_legacy_primary_secret() {
    assert!(matches!(
        resolve_secrets(map_lookup(&[]), false),
        Err(CryptoError::InsecureOrMissingAuthSecret)
    ));
    assert!(matches!(
        resolve_secrets(map_lookup(&[("BETTER_AUTH_SECRET", "")]), false),
        Err(CryptoError::InsecureOrMissingAuthSecret)
    ));
    assert!(matches!(
        resolve_secrets(map_lookup(&[("BETTER_AUTH_SECRET", "   \n\t ")]), false),
        Err(CryptoError::InsecureOrMissingAuthSecret)
    ));
    assert!(matches!(
        resolve_secrets(
            map_lookup(&[("BETTER_AUTH_SECRET", HARDCODED_LEGACY_SECRET)]),
            true
        ),
        Err(CryptoError::InsecureOrMissingAuthSecret)
    ));
    assert!(matches!(
        resolve_secrets(
            map_lookup(&[
                ("BETTER_AUTH_SECRET", "strong-auth-secret"),
                ("ENCRYPTION_KEY", HARDCODED_LEGACY_SECRET),
            ]),
            true
        ),
        Err(CryptoError::InsecureEncryptionKey)
    ));

    let legacy_enc_file = temp_file_path("legacy-enc-key");
    fs::write(&legacy_enc_file, format!("  {HARDCODED_LEGACY_SECRET}\n"))
        .expect("write legacy enc file");
    let res = resolve_secrets(
        map_lookup(&[
            ("BETTER_AUTH_SECRET", "strong-auth-secret"),
            ("ENCRYPTION_KEY_FILE", legacy_enc_file.to_str().unwrap()),
        ]),
        false,
    );
    let _ = fs::remove_file(&legacy_enc_file);
    assert!(matches!(res, Err(CryptoError::InsecureEncryptionKey)));

    let legacy_file = temp_file_path("legacy-auth-secret");
    fs::write(&legacy_file, format!("  {HARDCODED_LEGACY_SECRET}\n")).expect("write legacy file");
    let res = resolve_secrets(
        map_lookup(&[("BETTER_AUTH_SECRET_FILE", legacy_file.to_str().unwrap())]),
        false,
    );
    let _ = fs::remove_file(&legacy_file);
    assert!(matches!(res, Err(CryptoError::InsecureOrMissingAuthSecret)));

    let empty_file = temp_file_path("empty-auth-secret");
    fs::write(&empty_file, "\n   \t\n").expect("write empty file");
    let res = resolve_secrets(
        map_lookup(&[("BETTER_AUTH_SECRET_FILE", empty_file.to_str().unwrap())]),
        false,
    );
    let _ = fs::remove_file(&empty_file);
    assert!(matches!(res, Err(CryptoError::InsecureOrMissingAuthSecret)));
}

#[test]
fn test_resolve_secrets_reads_file_variants_and_trims_newline() {
    let auth_file = temp_file_path("auth-secret");
    let enc_file = temp_file_path("enc-key");
    fs::write(&auth_file, "  auth-from-file  \n").expect("write auth file");
    fs::write(&enc_file, "enc-from-file\r\n").expect("write enc file");

    let resolved = resolve_secrets(
        map_lookup(&[
            ("BETTER_AUTH_SECRET_FILE", auth_file.to_str().unwrap()),
            ("ENCRYPTION_KEY_FILE", enc_file.to_str().unwrap()),
        ]),
        true,
    )
    .expect("resolve from files");

    let _ = fs::remove_file(&auth_file);
    let _ = fs::remove_file(&enc_file);

    assert_eq!(resolved.better_auth_secret, "auth-from-file");
    assert_eq!(resolved.encryption_secret.as_deref(), Some("enc-from-file"));
    assert!(resolved.allow_legacy_decrypt);
}

#[test]
fn test_backup_encryption_key_hex_lines_supported() {
    let missing_path = temp_file_path("does-not-exist-key");
    let secrets = secrets_with("current-secret", None, false);
    let cipher_missing =
        FieldCipher::new(&secrets, Some(&missing_path)).expect("missing backup key is ok");
    assert!(matches!(
        cipher_missing.decrypt(NODE_BACKUP_FIXTURE),
        Err(CryptoError::DecryptFailed)
    ));

    let backup_path = temp_file_path("backup-encryption.key");
    let contents = format!(
        "\n# restored server encryption keys\nnot-valid-hex\ndeadbeef\n  {NODE_BACKUP_KEY_HEX}  \n{NODE_PRIMARY_KEY_HEX}\n\n"
    );
    fs::write(&backup_path, contents).expect("write backup keys");

    let cipher = FieldCipher::new(&secrets, Some(&backup_path)).expect("cipher with backup keys");
    let _ = fs::remove_file(&backup_path);

    assert_eq!(
        cipher
            .decrypt(NODE_BACKUP_FIXTURE)
            .expect("decrypt with backup key"),
        "restored-from-backup-key"
    );
}

#[test]
fn test_corrupted_truncated_and_bad_base64_return_err_without_secret_leak() {
    let secret = "ultra-sensitive-auth-secret-xyz";
    let plaintext = "top-secret-api-token-abc";
    let cipher =
        FieldCipher::new(&secrets_with(secret, Some("enc-key-sentinel-999"), false), None)
            .expect("cipher init");

    let valid = cipher.encrypt(plaintext).expect("encrypt");
    let mut bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &valid[ENCRYPTION_PREFIX.len()..],
    )
    .expect("decode valid base64");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let corrupted = format!(
        "{ENCRYPTION_PREFIX}{}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes)
    );
    let truncated = format!(
        "{ENCRYPTION_PREFIX}{}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes[..15])
    );
    let bad_base64 = format!("{ENCRYPTION_PREFIX}!!!not-base64-payload-sentinel!!!");

    for case in [&corrupted, &truncated, &bad_base64] {
        let err = cipher.decrypt(case).expect_err("must fail decryption");
        assert!(matches!(err, CryptoError::DecryptFailed));
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains(secret), "leaked auth secret: {rendered}");
        assert!(
            !rendered.contains("enc-key-sentinel-999"),
            "leaked encryption key: {rendered}"
        );
        assert!(
            !rendered.contains(plaintext),
            "leaked plaintext: {rendered}"
        );
        assert!(!rendered.contains(case), "leaked ciphertext: {rendered}");
        assert!(
            !rendered.contains("not-base64-payload-sentinel"),
            "leaked bad payload: {rendered}"
        );
    }

    let debug_secrets = format!("{:?}", secrets_with(secret, Some("enc-key-sentinel-999"), false));
    assert!(!debug_secrets.contains(secret));
    assert!(!debug_secrets.contains("enc-key-sentinel-999"));
}

#[test]
fn test_plaintext_without_prefix_passes_through() {
    let cipher =
        FieldCipher::new(&secrets_with("primary-secret", None, false), None).expect("cipher init");

    assert!(!FieldCipher::is_encrypted("plain-text-value"));
    assert_eq!(
        cipher.decrypt("plain-text-value").expect("passthrough"),
        "plain-text-value"
    );
    assert_eq!(cipher.decrypt("").expect("empty passthrough"), "");
}

#[test]
fn test_field_cipher_rejects_empty_or_legacy_primary_secrets() {
    for bad_auth in ["", "   \n\t ", HARDCODED_LEGACY_SECRET, "  better-auth-secret-123456789\n"] {
        let err = FieldCipher::new(&secrets_with(bad_auth, None, true), None)
            .expect_err("must reject bad auth secret");
        assert_eq!(err, CryptoError::InsecureOrMissingAuthSecret);
        assert!(!err.to_string().contains(HARDCODED_LEGACY_SECRET));

        let err_with_enc = FieldCipher::new(
            &secrets_with(bad_auth, Some("strong-encryption-key"), true),
            None,
        )
        .expect_err("must reject bad auth secret even when encryption_secret is set");
        assert_eq!(err_with_enc, CryptoError::InsecureOrMissingAuthSecret);
    }

    for bad_enc in ["", "   \n\t ", HARDCODED_LEGACY_SECRET, "  better-auth-secret-123456789\n"] {
        let err = FieldCipher::new(
            &secrets_with("strong-auth-secret", Some(bad_enc), true),
            None,
        )
        .expect_err("must reject bad encryption secret");
        assert_eq!(err, CryptoError::InsecureEncryptionKey);
        assert!(!err.to_string().contains(HARDCODED_LEGACY_SECRET));
    }

    let valid_with_legacy_fallback =
        FieldCipher::new(&secrets_with("strong-auth-secret", None, true), None)
            .expect("valid auth secret with legacy decrypt fallback must succeed");
    assert_eq!(
        valid_with_legacy_fallback
            .decrypt(NODE_LEGACY_FIXTURE)
            .expect("decrypt-only legacy fallback still works"),
        "legacy-secret-value-from-node"
    );
    let newly_encrypted = valid_with_legacy_fallback
        .encrypt("fresh-value")
        .expect("encrypt with strong primary key");
    let other_with_legacy = FieldCipher::new(&secrets_with("other-strong-secret", None, true), None)
        .expect("other cipher init");
    assert_eq!(
        other_with_legacy.decrypt(&newly_encrypted),
        Err(CryptoError::DecryptFailed),
        "newly encrypted value must not be encrypted under the legacy secret"
    );
}
