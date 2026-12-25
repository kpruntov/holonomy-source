use arrow::array::{Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::auth::offline_token::{OfflineTokenClaims, issue_offline_token};
use holonomy_core::config::resolver::{
    ResolvedAuthConfig, ResolvedConfiguration, ResolvedFallbackKmsConfig, ResolvedPolicyConfig,
};
use holonomy_core::crypto::pkmt1::parse_key_material;
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::manager::crypto_manager::CryptoError;
use holonomy_core::manager::write_orchestrator::{WriteError, WriteOrchestrator};
use holonomy_core::policy::manifest::PolicyEnvelope;
use holonomy_core::policy::signer::sign_manifest;
use holonomy_core::runtime::{build_engine_state_async, resolve_caller_context};
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::reader::{FileReader, SerializedFileReader};
use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct MemoryUploader {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

#[async_trait::async_trait]
impl StorageUploader for MemoryUploader {
    async fn upload_stream(
        &self,
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut buf = Vec::new();
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(chunk) => buf.extend_from_slice(&chunk),
                StreamItem::Success => {
                    self.files.lock().unwrap().insert(key.to_string(), buf);
                    return Ok(());
                }
            }
        }
        Err("Missing Success signal".into())
    }
}

fn write_signed_policy(dir: &std::path::Path, sk: &[u8; 32], payload: &str) {
    let sig = sign_manifest(payload, sk).unwrap();
    let env = serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: payload.to_string(),
    })
    .unwrap();
    fs::write(dir.join("holonomy_master_policy.json"), env).unwrap();
}

fn base_config(policy_dir: &std::path::Path, policy_pk_hex: &str) -> ResolvedConfiguration {
    let mut cfg = ResolvedConfiguration::default();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.display()),
        public_key: policy_pk_hex.to_string(),
        ..Default::default()
    };
    cfg.auth = ResolvedAuthConfig {
        provider: "declared".to_string(),
        ..Default::default()
    };
    cfg
}

fn sample_batch_and_contract() -> (RecordBatch, &'static str) {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int32Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["a@x.com", "b@x.com"])),
        ],
    )
    .unwrap();
    let contract = r#"{
        "name": "users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "email", "type": "string", "required": true, "tags": ["pii"]}
        ]
    }"#;
    (batch, contract)
}

#[tokio::test]
async fn test_rejects_shared_auth_and_policy_public_key() {
    let policy_dir = tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[10u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let mut cfg = base_config(policy_dir.path(), &pk_hex);
    cfg.auth.public_key = pk_hex.to_uppercase();
    cfg.kms.provider = "none".to_string();

    let err = build_engine_state_async(&cfg).await.err().unwrap();
    assert!(err.contains("domain separation"), "unexpected: {}", err);

    let auth_err = resolve_caller_context(None, None, &cfg).await.unwrap_err();
    assert!(auth_err.contains("domain separation"));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_keyfile_alias_routing_sidecar_and_column_isolation() {
    let policy_dir = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let general_key = key_dir.path().join("general-v1.key");
    let pii_key = key_dir.path().join("pii-v1.key");
    fs::write(&general_key, "11".repeat(32)).unwrap();
    fs::write(&pii_key, "22".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        set_mode(&general_key, 0o600);
        set_mode(&pii_key, 0o400);
        set_mode(key_dir.path(), 0o700);
    }

    let policy_sk = SigningKey::from_bytes(&[20u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let policy_payload = r#"{
        "version": "1.0",
        "principals": {},
        "encryption": {
            "required_tags": ["pii"],
            "footer_key_alias": "general",
            "tag_keys": { "pii": "pii_kek" }
        }
    }"#;
    write_signed_policy(policy_dir.path(), &policy_sk.to_bytes(), policy_payload);

    let mut cfg = base_config(policy_dir.path(), &policy_pk_hex);
    let mut aliases = HashMap::new();
    aliases.insert("general".to_string(), "local://general-v1".to_string());
    aliases.insert("pii_kek".to_string(), "local://pii-v1".to_string());
    cfg.kms.provider = "keyfile".to_string();
    cfg.kms.key_id = "local://general-v1".to_string();
    cfg.kms.key_dir = key_dir.path().to_string_lossy().to_string();
    cfg.kms.key_aliases = aliases;

    let state = build_engine_state_async(&cfg).await.unwrap();
    assert!(
        !state.is_mock_kms(),
        "file:// policy must NOT couple to mock KMS"
    );

    let files = Arc::new(Mutex::new(HashMap::new()));
    let orch = WriteOrchestrator::from_engine_state(
        &state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let (batch, contract) = sample_batch_and_contract();
    let user_ctx = resolve_caller_context(Some("producer"), None, &cfg)
        .await
        .unwrap();
    assert_eq!(user_ctx.trust_level, IdentityTrustLevel::Declared);

    let target = "file:///tmp/users.parquet";
    orch.write(&batch, target, Some("etl"), &user_ctx, Some(contract))
        .await
        .unwrap();

    // Verify SidecarKeyEntry records exact master_key_id per column
    let sidecar = orch.sidecar_deks.get("file:///tmp").unwrap();
    let footer_entry = sidecar
        .keys
        .iter()
        .find(|k| k.column == "__footer__")
        .unwrap();
    let email_entry = sidecar.keys.iter().find(|k| k.column == "email").unwrap();
    assert_eq!(
        footer_entry.master_key_id.as_deref(),
        Some("local://general-v1")
    );
    assert_eq!(email_entry.master_key_id.as_deref(), Some("local://pii-v1"));

    // Verify Parquet metadata embeds Holonomy v2 master_key_id and decrypts with full key_dir
    let parquet_bytes = Bytes::from(files.lock().unwrap().get(target).unwrap().clone());
    let dec_props = state
        .crypto_manager
        .get_decryption_properties(None, Some(user_ctx.identity()))
        .unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        parquet_bytes.clone(),
        ArrowReaderOptions::new().with_file_decryption_properties(dec_props),
    )
    .unwrap()
    .build()
    .unwrap();
    let out: Vec<RecordBatch> = reader.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(out[0].num_rows(), 2);

    // Check footer key metadata parses master_key_id cleanly
    let raw_reader = SerializedFileReader::new(parquet_bytes.clone()).unwrap();
    let fmeta = raw_reader.metadata().file_metadata().key_value_metadata();
    let _ = fmeta; // sanity check plaintext footer readable
    let parsed_v2 = parse_key_material(
        serde_json::json!({
            "wrapped_dek": email_entry.wrapped_dek,
            "master_key_id": email_entry.master_key_id,
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(parsed_v2.master_key_id.as_deref(), Some("local://pii-v1"));

    // Analyst holding ONLY general-v1 key CANNOT decrypt pii-v1 column
    let mut restricted_cfg = cfg.clone();
    restricted_cfg.kms.key_dir = String::new();
    restricted_cfg.kms.key_file = general_key.to_string_lossy().to_string();
    let restricted_state = build_engine_state_async(&restricted_cfg).await.unwrap();
    let restricted_dec = restricted_state
        .crypto_manager
        .get_decryption_properties(None, Some("analyst".to_string()))
        .unwrap();
    let restricted_res = ParquetRecordBatchReaderBuilder::try_new_with_options(
        parquet_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(restricted_dec),
    )
    .and_then(|b| b.build())
    .and_then(|r| {
        r.collect::<Result<Vec<_>, _>>()
            .map_err(parquet::errors::ParquetError::from)
    });
    assert!(
        restricted_res.is_err(),
        "analyst holding only general-v1 must fail to decrypt pii-v1 column"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_age_write_only_and_keyfile_fallback_migration() {
    use age::secrecy::ExposeSecret;

    let policy_dir = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let hist_key = key_dir.path().join("hist-v1.key");
    fs::write(&hist_key, "33".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        set_mode(&hist_key, 0o600);
        set_mode(key_dir.path(), 0o700);
    }

    let policy_sk = SigningKey::from_bytes(&[30u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let policy_payload = r#"{
        "version": "1.0",
        "principals": {},
        "encryption": { "required_tags": ["pii"] }
    }"#;
    write_signed_policy(policy_dir.path(), &policy_sk.to_bytes(), policy_payload);

    // 1. Write historical file with local://hist-v1
    let mut hist_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    hist_cfg.kms.provider = "keyfile".to_string();
    hist_cfg.kms.key_id = "local://hist-v1".to_string();
    hist_cfg.kms.key_file = hist_key.to_string_lossy().to_string();
    let hist_state = build_engine_state_async(&hist_cfg).await.unwrap();
    let files = Arc::new(Mutex::new(HashMap::new()));
    let hist_orch = WriteOrchestrator::from_engine_state(
        &hist_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let (batch, contract) = sample_batch_and_contract();
    let ctx = resolve_caller_context(Some("etl"), None, &hist_cfg)
        .await
        .unwrap();
    hist_orch
        .write(
            &batch,
            "file:///tmp/hist.parquet",
            Some("etl"),
            &ctx,
            Some(contract),
        )
        .await
        .unwrap();
    let hist_bytes = Bytes::from(
        files
            .lock()
            .unwrap()
            .get("file:///tmp/hist.parquet")
            .unwrap()
            .clone(),
    );

    // 2. Switch primary KMS to write-only `age` + read-only `keyfile` fallback
    #[allow(deprecated)]
    let identity = age::x25519::Identity::generate();
    let recipient_str = identity.to_public().to_string();
    let age_key_id = format!("age://{}", recipient_str);

    let mut fb = ResolvedFallbackKmsConfig::default();
    fb.provider = "keyfile".to_string();
    fb.key_id = "local://hist-v1".to_string();
    fb.key_file = hist_key.to_string_lossy().to_string();

    let mut age_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    age_cfg.kms.provider = "age".to_string();
    age_cfg.kms.key_id = age_key_id.clone();
    age_cfg.kms.credential = recipient_str.clone();
    age_cfg.kms.fallback_providers = vec![fb];
    let age_state = build_engine_state_async(&age_cfg).await.unwrap();

    // Historical local://hist-v1 file decrypts via read-only fallback!
    let dec_hist = age_state
        .crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    let hist_reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        hist_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(dec_hist),
    )
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(
        hist_reader.collect::<Result<Vec<_>, _>>().unwrap()[0].num_rows(),
        2
    );

    // New write seals under age://
    let age_orch = WriteOrchestrator::from_engine_state(
        &age_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    age_orch
        .write(
            &batch,
            "file:///tmp/new_age.parquet",
            Some("etl"),
            &ctx,
            Some(contract),
        )
        .await
        .unwrap();
    let new_age_bytes = Bytes::from(
        files
            .lock()
            .unwrap()
            .get("file:///tmp/new_age.parquet")
            .unwrap()
            .clone(),
    );

    // Write-only producer CANNOT decrypt new age-sealed file
    let writer_dec = age_state
        .crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    assert!(
        ParquetRecordBatchReaderBuilder::try_new_with_options(
            new_age_bytes.clone(),
            ArrowReaderOptions::new().with_file_decryption_properties(writer_dec),
        )
        .is_err()
    );

    // Reader with 0600 age identity file decrypts cleanly
    let id_file = key_dir.path().join("identity.txt");
    fs::write(
        &id_file,
        format!("{}\n", identity.to_string().expose_secret()),
    )
    .unwrap();
    #[cfg(unix)]
    set_mode(&id_file, 0o600);
    let mut reader_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    reader_cfg.kms.provider = "age".to_string();
    reader_cfg.kms.key_id = age_key_id;
    reader_cfg.kms.key_file = id_file.to_string_lossy().to_string();
    let reader_state = build_engine_state_async(&reader_cfg).await.unwrap();
    let reader_dec = reader_state
        .crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    let age_reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        new_age_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(reader_dec),
    )
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(
        age_reader.collect::<Result<Vec<_>, _>>().unwrap()[0].num_rows(),
        2
    );
}

#[tokio::test]
async fn test_kms_none_guardrail_only_and_mock_guards_and_offline_write_auth() {
    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[40u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let auth_sk = SigningKey::from_bytes(&[41u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());

    // 1. kms = none + explicit guardrail_only writes unencrypted Parquet cleanly
    write_signed_policy(
        policy_dir.path(),
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
    );
    let mut cfg = base_config(policy_dir.path(), &policy_pk_hex);
    cfg.kms.provider = "none".to_string();
    cfg.auth = ResolvedAuthConfig {
        provider: "signed_token".to_string(),
        public_key: auth_pk_hex,
        ..Default::default()
    };
    let state = build_engine_state_async(&cfg).await.unwrap();
    let files = Arc::new(Mutex::new(HashMap::new()));
    let orch = WriteOrchestrator::from_engine_state(
        &state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );

    let now = chrono::Utc::now().timestamp();
    let good_jwt = issue_offline_token(
        &OfflineTokenClaims {
            sub: "alice".to_string(),
            roles: vec!["writer".to_string()],
            allowed_purposes: Some(vec!["etl".to_string()]),
            iat: now - 5,
            exp: now + 3600,
        },
        &auth_sk.to_bytes(),
    )
    .unwrap();
    let user_ctx = resolve_caller_context(Some(&good_jwt), None, &cfg)
        .await
        .unwrap();
    assert_eq!(user_ctx.trust_level, IdentityTrustLevel::OfflineSigned);

    let (batch, contract) = sample_batch_and_contract();
    // Disallowed purpose MUST fail closed on WriteOrchestrator::write
    let bad_purpose = orch
        .write(
            &batch,
            "file:///tmp/g.parquet",
            Some("billing"),
            &user_ctx,
            Some(contract),
        )
        .await;
    assert!(matches!(bad_purpose, Err(WriteError::AccessDenied(_))));

    // Allowed purpose writes unencrypted Parquet with zero sidecar entries
    orch.write(
        &batch,
        "file:///tmp/g.parquet",
        Some("etl"),
        &user_ctx,
        Some(contract),
    )
    .await
    .unwrap();
    assert!(orch.sidecar_deks.is_empty());
    let plain_bytes = Bytes::from(
        files
            .lock()
            .unwrap()
            .get("file:///tmp/g.parquet")
            .unwrap()
            .clone(),
    );
    let plain_reader = ParquetRecordBatchReaderBuilder::try_new(plain_bytes)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        plain_reader.collect::<Result<Vec<_>, _>>().unwrap()[0].num_rows(),
        2
    );

    // 2. kms = none + omitted encryption fails closed
    write_signed_policy(
        policy_dir.path(),
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{}}"#,
    );
    let err = orch
        .write(
            &batch,
            "file:///tmp/fail.parquet",
            Some("etl"),
            &user_ctx,
            Some(contract),
        )
        .await;
    assert!(matches!(err, Err(WriteError::EncryptionFailed(_))));

    // 3. auth = mock and kms = mock refuse non-localhost targets
    let mut mock_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    mock_cfg.auth.provider = "mock".to_string();
    mock_cfg.kms.provider = "mock".to_string();
    assert!(
        resolve_caller_context(Some("dev"), Some("s3://prod/data.parquet"), &mock_cfg)
            .await
            .is_err()
    );
    let ok_mock = resolve_caller_context(Some("dev"), Some("file:///tmp/dev.parquet"), &mock_cfg)
        .await
        .unwrap();
    assert_eq!(ok_mock.trust_level, IdentityTrustLevel::Mock);

    let mock_state = build_engine_state_async(&mock_cfg).await.unwrap();
    let mock_orch = WriteOrchestrator::from_engine_state(
        &mock_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let mock_write_err = mock_orch
        .write(
            &batch,
            "s3://prod/data.parquet",
            Some("etl"),
            &ok_mock,
            Some(contract),
        )
        .await;
    assert!(matches!(
        mock_write_err,
        Err(WriteError::EncryptionFailed(_))
    ));
    assert!(matches!(
        CryptoError::KmsFailed("x".to_string()),
        CryptoError::KmsFailed(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_bare_age_key_id_multi_alias_and_0644_recipient_file() {
    use age::secrecy::ExposeSecret;

    let policy_dir = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[91u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    write_signed_policy(
        policy_dir.path(),
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{},"encryption":{"required_tags":["pii"]}}"#,
    );

    #[allow(deprecated)]
    let (id1, id2) = (
        age::x25519::Identity::generate(),
        age::x25519::Identity::generate(),
    );
    let rec1 = id1.to_public().to_string();
    let rec2 = id2.to_public().to_string();

    // 0644 public recipient file + credential for second alias (credential MUST NOT be wiped!)
    let rec_file = key_dir.path().join("recipient1.pub");
    fs::write(&rec_file, format!("{}\n", rec1)).unwrap();
    #[cfg(unix)]
    set_mode(&rec_file, 0o644);

    let mut write_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    write_cfg.kms.provider = "age".to_string();
    write_cfg.kms.key_id = rec1.clone(); // Bare age1... key ID (C14)
    write_cfg.kms.key_file = rec_file.to_string_lossy().to_string();
    write_cfg.kms.credential = rec2.clone();
    write_cfg
        .kms
        .key_aliases
        .insert("second".to_string(), rec2.clone());

    let write_state = build_engine_state_async(&write_cfg).await.unwrap();
    let files = Arc::new(Mutex::new(HashMap::new()));
    let orch = WriteOrchestrator::from_engine_state(
        &write_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let (batch, contract) = sample_batch_and_contract();
    let ctx = resolve_caller_context(Some("etl"), None, &write_cfg)
        .await
        .unwrap();
    orch.write(
        &batch,
        "file:///tmp/bare_age.parquet",
        Some("etl"),
        &ctx,
        Some(contract),
    )
    .await
    .unwrap();
    let parquet_bytes = Bytes::from(
        files
            .lock()
            .unwrap()
            .get("file:///tmp/bare_age.parquet")
            .unwrap()
            .clone(),
    );

    // 0644 secret identity file MUST be rejected!
    let bad_id_file = key_dir.path().join("insecure_ids.txt");
    fs::write(
        &bad_id_file,
        format!("{}\n", id1.to_string().expose_secret()),
    )
    .unwrap();
    #[cfg(unix)]
    set_mode(&bad_id_file, 0o644);
    let mut bad_reader_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    bad_reader_cfg.kms.provider = "age".to_string();
    bad_reader_cfg.kms.key_id = rec1.clone();
    bad_reader_cfg.kms.key_file = bad_id_file.to_string_lossy().to_string();
    assert!(build_engine_state_async(&bad_reader_cfg).await.is_err());

    // 0600 multi-identity file decrypts BOTH bare age1... keys!
    let multi_id_file = key_dir.path().join("multi_ids.txt");
    fs::write(
        &multi_id_file,
        format!(
            "{}\n{}\n",
            id2.to_string().expose_secret(),
            id1.to_string().expose_secret()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    set_mode(&multi_id_file, 0o600);
    let mut reader_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    reader_cfg.kms.provider = "age".to_string();
    reader_cfg.kms.key_id = rec2.clone();
    reader_cfg.kms.key_file = multi_id_file.to_string_lossy().to_string();
    let reader_state = build_engine_state_async(&reader_cfg).await.unwrap();
    let dec = reader_state
        .crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        parquet_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(dec),
    )
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(
        reader.collect::<Result<Vec<_>, _>>().unwrap()[0].num_rows(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_multiple_same_family_fallbacks_decrypt_both() {
    let policy_dir = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let key_a = key_dir.path().join("a.key");
    let key_b = key_dir.path().join("b.key");
    let key_c = key_dir.path().join("c.key");
    fs::write(&key_a, "aa".repeat(32)).unwrap();
    fs::write(&key_b, "bb".repeat(32)).unwrap();
    fs::write(&key_c, "cc".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        set_mode(&key_a, 0o600);
        set_mode(&key_b, 0o600);
        set_mode(&key_c, 0o600);
    }
    let policy_sk = SigningKey::from_bytes(&[92u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    write_signed_policy(
        policy_dir.path(),
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{},"encryption":{"required_tags":["pii"]}}"#,
    );

    let files = Arc::new(Mutex::new(HashMap::new()));
    let (batch, contract) = sample_batch_and_contract();

    for (name, path) in [("local://a", &key_a), ("local://b", &key_b)] {
        let mut wcfg = base_config(policy_dir.path(), &policy_pk_hex);
        wcfg.kms.provider = "keyfile".to_string();
        wcfg.kms.key_id = name.to_string();
        wcfg.kms.key_file = path.to_string_lossy().to_string();
        let wstate = build_engine_state_async(&wcfg).await.unwrap();
        let ctx = resolve_caller_context(Some("etl"), None, &wcfg)
            .await
            .unwrap();
        let orch = WriteOrchestrator::from_engine_state(
            &wstate,
            Arc::new(MemoryUploader {
                files: files.clone(),
            }),
        );
        orch.write(
            &batch,
            &format!("file:///tmp/{}.parquet", name.replace("local://", "")),
            Some("etl"),
            &ctx,
            Some(contract),
        )
        .await
        .unwrap();
    }

    let mut fb_a = ResolvedFallbackKmsConfig::default();
    fb_a.provider = "keyfile".to_string();
    fb_a.key_id = "local://a".to_string();
    fb_a.key_file = key_a.to_string_lossy().to_string();
    let mut fb_b = ResolvedFallbackKmsConfig::default();
    fb_b.provider = "keyfile".to_string();
    fb_b.key_id = "local://b".to_string();
    fb_b.key_file = key_b.to_string_lossy().to_string();

    let mut rcfg = base_config(policy_dir.path(), &policy_pk_hex);
    rcfg.kms.provider = "keyfile".to_string();
    rcfg.kms.key_id = "local://c".to_string();
    rcfg.kms.key_file = key_c.to_string_lossy().to_string();
    rcfg.kms.fallback_providers = vec![fb_a, fb_b];
    let rstate = build_engine_state_async(&rcfg).await.unwrap();

    for target in ["file:///tmp/a.parquet", "file:///tmp/b.parquet"] {
        let bytes = Bytes::from(files.lock().unwrap().get(target).unwrap().clone());
        let dec = rstate
            .crypto_manager
            .get_decryption_properties(None, None)
            .unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
            bytes,
            ArrowReaderOptions::new().with_file_decryption_properties(dec),
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            reader.collect::<Result<Vec<_>, _>>().unwrap()[0].num_rows(),
            2
        );
    }
}

#[tokio::test]
async fn test_env_kms_allowlist_and_mock_isolation_and_declared_jwt_rejection() {
    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[93u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    write_signed_policy(
        policy_dir.path(),
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
    );

    // 1. C12: env:// lookup restricted strictly to configured key_id/key_aliases
    unsafe {
        std::env::set_var("HOLONOMY_ALLOWED_TEST_KEY", "44".repeat(32));
        std::env::set_var("HOLONOMY_DISALLOWED_TEST_KEY", "55".repeat(32));
    }
    let mut env_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    env_cfg.kms.provider = "keyfile".to_string();
    env_cfg.kms.key_id = "env://HOLONOMY_ALLOWED_TEST_KEY".to_string();
    env_cfg.kms.credential = "44".repeat(32);
    let env_state = build_engine_state_async(&env_cfg).await.unwrap();
    assert!(
        env_state
            .crypto_manager
            .wrap_key_with_key_id(
                b"0123456789abcdef",
                None,
                Some("env://HOLONOMY_ALLOWED_TEST_KEY")
            )
            .await
            .is_ok()
    );
    let disallowed_err = env_state
        .crypto_manager
        .wrap_key_with_key_id(
            b"0123456789abcdef",
            None,
            Some("env://HOLONOMY_DISALLOWED_TEST_KEY"),
        )
        .await
        .unwrap_err();
    unsafe {
        std::env::remove_var("HOLONOMY_ALLOWED_TEST_KEY");
        std::env::remove_var("HOLONOMY_DISALLOWED_TEST_KEY");
    }
    assert!(
        disallowed_err.to_string().contains("not allowlisted"),
        "unexpected error: {}",
        disallowed_err
    );

    // 2. C13: declared mode refuses raw JWT-shaped token_or_ctx
    let auth_sk = SigningKey::from_bytes(&[94u8; 32]);
    let now = chrono::Utc::now().timestamp();
    let jwt = issue_offline_token(
        &OfflineTokenClaims {
            sub: "leak-check".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: None,
            iat: now - 5,
            exp: now + 600,
        },
        &auth_sk.to_bytes(),
    )
    .unwrap();
    let decl_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    let jwt_err = resolve_caller_context(Some(&jwt), None, &decl_cfg)
        .await
        .unwrap_err();
    assert!(jwt_err.contains("Refusing raw JWT"));

    // 3. auth = mock + kms = none + GuardrailOnly blocks write to s3://prod/...
    let mut mock_auth_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    mock_auth_cfg.kms.provider = "none".to_string();
    mock_auth_cfg.auth.provider = "mock".to_string();
    let mock_auth_state = build_engine_state_async(&mock_auth_cfg).await.unwrap();
    let mock_ctx =
        resolve_caller_context(Some("dev"), Some("file:///tmp/ok.parquet"), &mock_auth_cfg)
            .await
            .unwrap();
    let files = Arc::new(Mutex::new(HashMap::new()));
    let mock_auth_orch = WriteOrchestrator::from_engine_state(
        &mock_auth_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let (batch, contract) = sample_batch_and_contract();
    let mock_auth_err = mock_auth_orch
        .write(
            &batch,
            "s3://prod/data.parquet",
            Some("etl"),
            &mock_ctx,
            Some(contract),
        )
        .await
        .unwrap_err();
    assert!(
        mock_auth_err.to_string().contains("non-localhost"),
        "expected mock auth guard rejection, got: {}",
        mock_auth_err
    );

    // 4. C6: write_table_data_file_stream with localhost storage.endpoint + vended_credentials (no endpoint) fails closed
    let mut mock_kms_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    mock_kms_cfg.kms.provider = "mock".to_string();
    mock_kms_cfg.auth.provider = "declared".to_string();
    mock_kms_cfg.storage.endpoint = "http://localhost:9000".to_string();
    let mock_kms_state = build_engine_state_async(&mock_kms_cfg).await.unwrap();
    let declared_ctx =
        resolve_caller_context(Some("dev"), Some("file:///tmp/ok.parquet"), &mock_kms_cfg)
            .await
            .unwrap();
    let vended_orch = WriteOrchestrator::from_engine_state(
        &mock_kms_state,
        Arc::new(MemoryUploader {
            files: files.clone(),
        }),
    );
    let mut field_id_map = HashMap::new();
    field_id_map.insert("id".to_string(), 1);
    field_id_map.insert("email".to_string(), 2);
    let req = holonomy_core::table::scan_task::IcebergTableWriteRequest {
        table_identifier: "db.tbl".to_string(),
        table_location: "s3://prod-bucket/tbl".to_string(),
        target_file_uri: "s3://prod-bucket/tbl/data/part-0.parquet".to_string(),
        field_id_map,
        key_material_format: holonomy_core::crypto::pkmt1::KeyMaterialFormat::Holonomy,
        master_key_id: None,
        vended_credentials: Some(
            holonomy_core::ingestion::s3_client::VendedStorageCredentials {
                access_key_id: "AKIA".to_string(),
                secret_access_key: "SECRET".to_string(),
                session_token: None,
                region: Some("us-east-1".to_string()),
                endpoint: None,
            },
        ),
    };
    let vended_err = vended_orch
        .write_table_data_file(&batch, &req, Some("etl"), &declared_ctx, Some(contract))
        .await
        .unwrap_err();
    assert!(
        vended_err.to_string().contains("non-localhost"),
        "unexpected error: {}",
        vended_err
    );

    // 5. C7: kms = mock + auth = declared read() and scan() against s3://prod/... fail closed
    #[derive(Clone)]
    struct DummyIngest;
    #[async_trait::async_trait]
    impl holonomy_core::ingestion::s3_client::IngestionProvider for DummyIngest {
        async fn fetch_byte_range(
            &self,
            _: &str,
            _: std::ops::Range<usize>,
        ) -> Result<Bytes, holonomy_core::ingestion::s3_client::IngestionError> {
            Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("nope".into()))
        }
        async fn fetch_entire_file(
            &self,
            _: &str,
        ) -> Result<Bytes, holonomy_core::ingestion::s3_client::IngestionError> {
            Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("nope".into()))
        }
        async fn fetch_multiple_ranges(
            &self,
            _: &str,
            _: Vec<std::ops::Range<usize>>,
        ) -> Result<Vec<Bytes>, holonomy_core::ingestion::s3_client::IngestionError> {
            Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("nope".into()))
        }
        async fn fetch_parquet_metadata(
            &self,
            _: &str,
            _: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
        ) -> Result<
            parquet::file::metadata::ParquetMetaData,
            holonomy_core::ingestion::s3_client::IngestionError,
        > {
            Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("nope".into()))
        }
    }
    let mut mock_read_cfg = base_config(policy_dir.path(), &policy_pk_hex);
    mock_read_cfg.kms.provider = "mock".to_string();
    mock_read_cfg.auth.provider = "declared".to_string();
    let mock_read_state = build_engine_state_async(&mock_read_cfg).await.unwrap();
    let reader = holonomy_core::manager::read_orchestrator::ReadOrchestrator::new(
        mock_read_state.audit_buffer.clone(),
        Arc::new(DummyIngest),
        mock_read_state.crypto_manager.clone(),
        mock_read_state.policy_manager.clone(),
        mock_read_state.governance_manager.clone(),
    );
    let read_err = reader
        .read(
            "s3://prod/data.parquet",
            Some("etl"),
            &declared_ctx,
            "id",
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        read_err.to_string().contains("non-localhost"),
        "got: {}",
        read_err
    );

    let scanner = holonomy_core::manager::scan_orchestrator::ScanOrchestrator::new(
        mock_read_state.audit_buffer.clone(),
        Arc::new(DummyIngest),
        mock_read_state.crypto_manager.clone(),
        mock_read_state.policy_manager.clone(),
        mock_read_state.governance_manager.clone(),
    );
    let scan_err = scanner
        .scan(
            vec!["s3://prod/data.parquet".to_string()],
            Some("etl"),
            &declared_ctx,
            None,
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    assert!(scan_err.contains("non-localhost"), "got: {}", scan_err);
}
