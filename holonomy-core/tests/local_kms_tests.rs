use base64::Engine;
use holonomy_core::local_kms::age_seal::AgeSealKmsAdapter;
use holonomy_core::local_kms::keyfile::{KeyfileKmsAdapter, parse_symmetric_key_material};
use holonomy_core::local_kms::mock_guard::{
    GuardedMockKmsProvider, TARGET_URI_CONTEXT_KEY, guard_mock_target,
};
use holonomy_core::manager::crypto_manager::{CryptoError, KmsProvider};
use std::collections::BTreeMap;
use std::fs;
use tempfile::tempdir;
use zeroize::Zeroizing;

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).unwrap();
}

#[tokio::test]
async fn test_keyfile_round_trip_hex_and_base64_and_aad_mismatch() {
    let dir = tempdir().unwrap();
    let hex_key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let key_path = dir.path().join("pii.key");
    fs::write(&key_path, hex_key).unwrap();
    #[cfg(unix)]
    set_mode(&key_path, 0o600);

    let adapter =
        KeyfileKmsAdapter::from_key_file("local://pii-v1".to_string(), &key_path).unwrap();
    let mut ctx = BTreeMap::new();
    ctx.insert("dataset".to_string(), "users".to_string());
    ctx.insert("column".to_string(), "email".to_string());
    let dek = b"0123456789abcdef";

    let wrapped = adapter.wrap_key(dek, Some(&ctx)).await.unwrap();
    assert!(wrapped.starts_with(b"HLK1"));
    let unwrapped = adapter.decrypt_dek(&wrapped, Some(&ctx)).await.unwrap();
    assert_eq!(unwrapped, dek);

    // Base64 encoding accepted identically
    let key_bytes = hex::decode(hex_key).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&key_bytes);
    let parsed_b64 = parse_symmetric_key_material(&b64).unwrap();
    assert_eq!(parsed_b64.as_slice(), key_bytes.as_slice());

    // Tampered ciphertext rejected
    let mut tampered = wrapped.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert_eq!(
        adapter.decrypt_dek(&tampered, Some(&ctx)).await,
        Err(CryptoError::DecryptionFailed)
    );

    // AAD mismatch rejected
    let mut wrong_ctx = ctx.clone();
    wrong_ctx.insert("column".to_string(), "ssn".to_string());
    assert_eq!(
        adapter.decrypt_dek(&wrapped, Some(&wrong_ctx)).await,
        Err(CryptoError::DecryptionFailed)
    );

    // Wrong key rejected
    let other_key = Zeroizing::new([0xAAu8; 32]);
    let other_adapter = KeyfileKmsAdapter::from_env("local://pii-v1".to_string(), None)
        .unwrap()
        .with_key("local://pii-v1", other_key);
    assert_eq!(
        other_adapter.decrypt_dek(&wrapped, Some(&ctx)).await,
        Err(CryptoError::DecryptionFailed)
    );
}

#[tokio::test]
async fn test_keyfile_multikey_dir_isolation_and_path_traversal() {
    let dir = tempdir().unwrap();
    let general_path = dir.path().join("general-v1.key");
    let pii_path = dir.path().join("pii-v1.key");
    fs::write(&general_path, "11".repeat(32)).unwrap();
    fs::write(&pii_path, "22".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        set_mode(&general_path, 0o400); // read-only mount allowed
        set_mode(&pii_path, 0o600);
        // World-writable key directory must be rejected
        set_mode(dir.path(), 0o777);
        assert!(
            KeyfileKmsAdapter::from_key_dir("local://general-v1".to_string(), dir.path()).is_err()
        );
        set_mode(dir.path(), 0o700);
    }

    let full_adapter =
        KeyfileKmsAdapter::from_key_dir("local://general-v1".to_string(), dir.path()).unwrap();
    let analyst_adapter =
        KeyfileKmsAdapter::from_key_file("local://general-v1".to_string(), &general_path).unwrap();

    let dek = b"fedcba9876543210";
    let wrapped_pii = full_adapter
        .wrap_key_with_key_id(dek, None, Some("local://pii-v1"))
        .await
        .unwrap();

    assert_eq!(
        full_adapter
            .decrypt_dek_with_key_id(&wrapped_pii, None, Some("local://pii-v1"))
            .await
            .unwrap(),
        dek
    );
    assert!(
        analyst_adapter
            .decrypt_dek_with_key_id(&wrapped_pii, None, Some("local://pii-v1"))
            .await
            .is_err()
    );

    // Path traversal key ID must fail closed
    assert!(
        full_adapter
            .wrap_key_with_key_id(dek, None, Some("local://../secret"))
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn test_keyfile_rejects_overly_permissive_mode() {
    let dir = tempdir().unwrap();
    let bad_path = dir.path().join("insecure.key");
    fs::write(&bad_path, "33".repeat(32)).unwrap();
    set_mode(&bad_path, 0o644);
    assert!(KeyfileKmsAdapter::from_key_file("local://insecure".to_string(), &bad_path).is_err());

    set_mode(&bad_path, 0o400);
    assert!(KeyfileKmsAdapter::from_key_file("local://insecure".to_string(), &bad_path).is_ok());
}

#[tokio::test]
#[serial_test::serial]
async fn test_keyfile_env_provider() {
    let var_name = "HOLONOMY_TEST_LOCAL_KEY_WAVE0";
    let key_hex = "44".repeat(32);
    unsafe {
        std::env::set_var(var_name, &key_hex);
    }

    let key_id = format!("env://{}", var_name);
    let adapter = KeyfileKmsAdapter::from_env(key_id.clone(), None).unwrap();
    let dek = b"abcdef0123456789";
    let wrapped = adapter.wrap_key(dek, None).await.unwrap();
    assert_eq!(adapter.decrypt_dek(&wrapped, None).await.unwrap(), dek);

    unsafe {
        std::env::remove_var(var_name);
    }
}

#[tokio::test]
async fn test_age_write_only_sealing_and_aad_verification() {
    use age::secrecy::ExposeSecret;

    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let recipient_str = identity.to_public().to_string();
    let identity_str = identity.to_string().expose_secret().to_string();

    let writer = AgeSealKmsAdapter::new("age://pii-v1".to_string())
        .with_recipient_str("age://pii-v1", &recipient_str)
        .unwrap();

    let mut ctx = BTreeMap::new();
    ctx.insert("dataset".to_string(), "patients".to_string());
    ctx.insert("column".to_string(), "diagnosis".to_string());
    let dek = b"0011223344556677";

    let sealed = writer.wrap_key(dek, Some(&ctx)).await.unwrap();

    // Write-only producer cannot decrypt what it sealed
    assert!(writer.decrypt_dek(&sealed, Some(&ctx)).await.is_err());

    // Reader with identity file decrypts cleanly
    let dir = tempdir().unwrap();
    let id_path = dir.path().join("age_identity.txt");
    fs::write(
        &id_path,
        format!("# public key: {}\n{}\n", recipient_str, identity_str),
    )
    .unwrap();
    #[cfg(unix)]
    set_mode(&id_path, 0o600);

    let reader = AgeSealKmsAdapter::new("age://pii-v1".to_string())
        .with_identity_file("age://pii-v1", &id_path)
        .unwrap();
    assert_eq!(reader.decrypt_dek(&sealed, Some(&ctx)).await.unwrap(), dek);

    // Transplanted AAD fails closed
    let mut wrong_ctx = ctx.clone();
    wrong_ctx.insert("column".to_string(), "other_col".to_string());
    assert_eq!(
        reader.decrypt_dek(&sealed, Some(&wrong_ctx)).await,
        Err(CryptoError::DecryptionFailed)
    );

    #[cfg(unix)]
    {
        set_mode(&id_path, 0o644);
        assert!(
            AgeSealKmsAdapter::new("age://pii-v1".to_string())
                .with_identity_file("age://pii-v1", &id_path)
                .is_err()
        );
    }
}

#[tokio::test]
async fn test_guarded_mock_target_enforcement() {
    assert!(guard_mock_target(Some("file:///tmp/data.parquet"), None, "KMS").is_ok());
    assert!(guard_mock_target(Some("http://localhost:4566/bucket/a.parquet"), None, "KMS").is_ok());
    assert!(
        guard_mock_target(
            Some("s3://bucket/a.parquet"),
            Some("http://127.0.0.1:4566"),
            "KMS"
        )
        .is_ok()
    );
    assert!(guard_mock_target(Some("s3://prod-bucket/a.parquet"), None, "KMS").is_err());
    assert!(
        guard_mock_target(
            Some("r2://prod-bucket/a.parquet"),
            Some("https://acct.r2.cloudflarestorage.com"),
            "KMS"
        )
        .is_err()
    );
    assert!(guard_mock_target(None, None, "KMS").is_err());

    let provider = GuardedMockKmsProvider::new(None);
    let dek = b"1234567890abcdef";
    // Missing target fails closed
    assert!(provider.wrap_key(dek, None).await.is_err());

    let mut remote_ctx = BTreeMap::new();
    remote_ctx.insert(
        TARGET_URI_CONTEXT_KEY.to_string(),
        "s3://prod-bucket/users.parquet".to_string(),
    );
    assert!(provider.wrap_key(dek, Some(&remote_ctx)).await.is_err());

    let mut local_ctx = BTreeMap::new();
    local_ctx.insert(
        TARGET_URI_CONTEXT_KEY.to_string(),
        "file:///tmp/users.parquet".to_string(),
    );
    let wrapped = provider.wrap_key(dek, Some(&local_ctx)).await.unwrap();
    assert_eq!(provider.decrypt_dek(&wrapped, None).await.unwrap(), dek);
}

#[tokio::test]
async fn test_adversarial_local_kms_and_mock_guard_oracles() {
    use age::secrecy::ExposeSecret;

    // 1. Keyfile rejects mock ciphertext and swapped master_key_id AAD (even with same key material!)
    let dir = tempdir().unwrap();
    let hex_key = "55".repeat(32);
    let key_path = dir.path().join("same.key");
    fs::write(&key_path, &hex_key).unwrap();
    #[cfg(unix)]
    set_mode(&key_path, 0o600);
    let adapter = KeyfileKmsAdapter::from_key_file("local://key-a".to_string(), &key_path)
        .unwrap()
        .with_key("local://key-b", Zeroizing::new([0x55u8; 32]));
    let dek = b"0123456789abcdef";
    let mut ctx = BTreeMap::new();
    ctx.insert("dataset".to_string(), "orders".to_string());

    let wrapped_a = adapter
        .wrap_key_with_key_id(dek, Some(&ctx), Some("local://key-a"))
        .await
        .unwrap();
    // Swapping master_key_id MUST fail even though key bytes are identical (AAD binds key_id)
    assert_eq!(
        adapter
            .decrypt_dek_with_key_id(&wrapped_a, Some(&ctx), Some("local://key-b"))
            .await,
        Err(CryptoError::DecryptionFailed)
    );
    // Mock ciphertext rejected explicitly
    assert!(matches!(
        adapter
            .decrypt_dek(b"kms_wrapped:1234567890abcdef", None)
            .await,
        Err(CryptoError::KmsFailed(_))
    ));
    // Invalid key stems rejected
    for bad_stem in ["local://.", "local://..", "local://a\\b", "local://C:foo"] {
        assert!(
            adapter
                .wrap_key_with_key_id(dek, None, Some(bad_stem))
                .await
                .is_err(),
            "stem {} must be rejected",
            bad_stem
        );
    }

    // 2. Unix permission bits strictly require 0600 or 0400
    #[cfg(unix)]
    {
        for bad_mode in [0o640, 0o620, 0o604, 0o602, 0o601, 0o700, 0o500, 0o200] {
            set_mode(&key_path, bad_mode);
            assert!(
                KeyfileKmsAdapter::from_key_file("local://k".to_string(), &key_path).is_err(),
                "mode {:o} must be rejected",
                bad_mode
            );
        }
        set_mode(&key_path, 0o600);
        assert!(KeyfileKmsAdapter::from_key_file("local://k".to_string(), &key_path).is_ok());
    }

    // 3. Age rejects mock ciphertext, wrong master_key_id, and wrong identity
    #[allow(deprecated)]
    let (id1, id2) = (
        age::x25519::Identity::generate(),
        age::x25519::Identity::generate(),
    );
    let writer = AgeSealKmsAdapter::new("age://k1".to_string())
        .with_recipient_str("age://k1", &id1.to_public().to_string())
        .unwrap();
    let sealed = writer.wrap_key(dek, Some(&ctx)).await.unwrap();
    let reader_same_secret_diff_id = AgeSealKmsAdapter::new("age://k2".to_string())
        .with_identity_str("age://k2", id1.to_string().expose_secret())
        .unwrap();
    assert_eq!(
        reader_same_secret_diff_id
            .decrypt_dek_with_key_id(&sealed, Some(&ctx), Some("age://k2"))
            .await,
        Err(CryptoError::DecryptionFailed)
    );
    let reader_wrong_id = AgeSealKmsAdapter::new("age://k1".to_string())
        .with_identity_str("age://k1", id2.to_string().expose_secret())
        .unwrap();
    assert_eq!(
        reader_wrong_id.decrypt_dek(&sealed, Some(&ctx)).await,
        Err(CryptoError::DecryptionFailed)
    );
    assert!(matches!(
        reader_wrong_id
            .decrypt_dek(b"kms_wrapped:1234567890abcdef", None)
            .await,
        Err(CryptoError::KmsFailed(_))
    ));

    // 4. Mock guard strictness: [::1], file://evil.com, ftp://localhost, s3:bucket, missing target w/ loopback endpoint
    assert!(guard_mock_target(Some("http://[::1]:4566/bucket/a.parquet"), None, "KMS").is_ok());
    assert!(guard_mock_target(Some("file://localhost/tmp/a.parquet"), None, "KMS").is_ok());
    assert!(guard_mock_target(Some("file://evil.com/share/a.parquet"), None, "KMS").is_err());
    assert!(guard_mock_target(Some("ftp://localhost/a.parquet"), None, "KMS").is_err());
    assert!(guard_mock_target(Some("s3:bucket/a.parquet"), None, "KMS").is_err());
    assert!(guard_mock_target(Some("10.0.0.1:9000/bucket/a.parquet"), None, "KMS").is_err());
    assert!(
        guard_mock_target(
            Some("s3a://bucket/a.parquet"),
            Some("https://s3.amazonaws.com"),
            "KMS"
        )
        .is_err()
    );
    let loopback_mock = GuardedMockKmsProvider::new(Some("http://127.0.0.1:4566".to_string()));
    assert!(
        loopback_mock.wrap_key(dek, None).await.is_err(),
        "missing target_uri MUST fail closed even when resolved_endpoint is loopback"
    );
}
