use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use holonomy_core::audit::ring_buffer::{Action, AuditRingBuffer};
use holonomy_core::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::local_kms::keyfile::KeyfileKmsAdapter;
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::schema::key_boundaries::{KeyBoundaryFormat, inspect_key_boundaries};
use holonomy_core::schema::verify_erasure::{
    ColumnErasureStatus, verify_post_erasure_unavailability,
};
use parquet::arrow::ArrowWriter;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

fn make_batch() -> RecordBatch {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int64Array::from(vec![1, 2, 3])),
            Arc::new(StringArray::from(vec!["a@x.com", "b@x.com", "c@x.com"])),
        ],
    )
    .unwrap()
}

fn user_ctx() -> UserContext {
    UserContext {
        sub: Some("auditor@example.com".to_string()),
        client_id: None,
        email: Some("auditor@example.com".to_string()),
        principals: vec!["auditor".to_string()],
        trust_level: IdentityTrustLevel::Declared,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    }
}

async fn write_encrypted_parquet(
    path: &std::path::Path,
    cm: &Arc<CryptoManager>,
    format: KeyMaterialFormat,
    master_key_id: &str,
    encrypt_footer: bool,
) {
    let batch = make_batch();
    let ds = path.file_stem().unwrap().to_string_lossy().into_owned();
    let footer_dek = PmeEncryptor::generate_or_get_dek_for_format(
        cm,
        &ds,
        "test",
        "__footer__",
        "writer",
        format,
        Some(master_key_id),
    )
    .await
    .unwrap();
    let email_dek = PmeEncryptor::generate_or_get_dek_for_format(
        cm,
        &ds,
        "test",
        "email",
        "writer",
        format,
        Some(master_key_id),
    )
    .await
    .unwrap();
    let mut col_deks = HashMap::new();
    let mut wrapped_col_deks = HashMap::new();
    col_deks.insert("email".to_string(), email_dek.plaintext);
    wrapped_col_deks.insert("email".to_string(), email_dek.wrapped);
    let mut enc = PmeEncryptor::new(
        ds,
        footer_dek.plaintext,
        footer_dek.wrapped,
        col_deks,
        wrapped_col_deks,
    );
    enc = match format {
        KeyMaterialFormat::Pkmt1 => enc.with_pkmt1_master_key_id(master_key_id),
        KeyMaterialFormat::Holonomy => enc.with_master_key_id(Some(master_key_id.to_string())),
    };
    let mut builder = enc.get_writer_properties_builder();
    if encrypt_footer {
        // Re-build with explicit encrypted footer to produce a real PARE file.
        let mut fe = parquet::encryption::encrypt::FileEncryptionProperties::builder(
            enc.footer_dek.as_slice().to_vec(),
        )
        .with_footer_key_metadata(
            holonomy_core::crypto::pkmt1::emit_holonomy_key_material_with_key_id(
                &enc.wrapped_footer_dek,
                &enc.dataset_name,
                "__footer__",
                Some(master_key_id),
            ),
        )
        .with_plaintext_footer(false)
        .with_column_key_and_metadata(
            "email",
            enc.column_deks["email"].as_slice().to_vec(),
            holonomy_core::crypto::pkmt1::emit_holonomy_key_material_with_key_id(
                &enc.wrapped_column_deks["email"],
                &enc.dataset_name,
                "email",
                Some(master_key_id),
            ),
        )
        .build()
        .unwrap();
        let _ = &mut fe;
        builder = parquet::file::properties::WriterProperties::builder()
            .with_file_encryption_properties(fe);
    }
    let file = std::fs::File::create(path).unwrap();
    let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(builder.build())).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
}

struct InconclusiveKms;

#[async_trait::async_trait]
impl KmsProvider for InconclusiveKms {
    async fn decrypt_dek(
        &self,
        _: &[u8],
        _: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::KmsFailed("IAM AccessDenied".to_string()))
    }
    async fn wrap_key(
        &self,
        _: &[u8],
        _: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::KmsFailed("unused".to_string()))
    }
}

#[tokio::test]
async fn test_inspect_keys_zero_kms_calls_and_pare_opaque_columns() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key = Zeroizing::new([0x11u8; 32]);
    let kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://v1".to_string(), &key_dir)
            .unwrap()
            .with_key("local://v1", key),
    );
    let cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );

    let par1_path = dir.path().join("users_v2.parquet");
    let pkmt1_path = dir.path().join("users_pkmt1.parquet");
    let pare_path = dir.path().join("users_pare.parquet");
    write_encrypted_parquet(
        &par1_path,
        &cm,
        KeyMaterialFormat::Holonomy,
        "local://v1",
        false,
    )
    .await;
    write_encrypted_parquet(
        &pkmt1_path,
        &cm,
        KeyMaterialFormat::Pkmt1,
        "local://v1",
        false,
    )
    .await;
    write_encrypted_parquet(
        &pare_path,
        &cm,
        KeyMaterialFormat::Holonomy,
        "local://v1",
        true,
    )
    .await;

    cm.reset_kms_stats();
    let reports = inspect_key_boundaries(None, None, &dir.path().to_string_lossy())
        .await
        .unwrap();
    assert_eq!(reports.len(), 3);
    assert_eq!(cm.kms_stats().unwrap_calls, 0);
    assert_eq!(cm.kms_stats().wrap_calls, 0);

    let par1 = reports
        .iter()
        .find(|r| r.file_uri.contains("users_v2"))
        .unwrap();
    assert!(!par1.encrypted_footer);
    assert_eq!(par1.footer_key_format, Some(KeyBoundaryFormat::HolonomyV2));
    assert_eq!(par1.footer_master_key_id.as_deref(), Some("local://v1"));
    let email_col = par1
        .columns
        .iter()
        .find(|c| c.column_name == "email")
        .unwrap();
    assert!(email_col.encrypted);
    assert_eq!(email_col.key_format, KeyBoundaryFormat::HolonomyV2);
    let id_col = par1.columns.iter().find(|c| c.column_name == "id").unwrap();
    assert!(!id_col.encrypted);
    assert_eq!(id_col.key_format, KeyBoundaryFormat::Plaintext);

    let pkmt1 = reports
        .iter()
        .find(|r| r.file_uri.contains("users_pkmt1"))
        .unwrap();
    assert_eq!(pkmt1.footer_key_format, Some(KeyBoundaryFormat::Pkmt1));

    let pare = reports
        .iter()
        .find(|r| r.file_uri.contains("users_pare"))
        .unwrap();
    assert!(pare.encrypted_footer);
    assert_eq!(pare.footer_key_format, Some(KeyBoundaryFormat::HolonomyV2));
    assert_eq!(pare.footer_master_key_id.as_deref(), Some("local://v1"));
    assert!(pare.columns.iter().all(|c| c.opaque));
}

#[tokio::test]
async fn test_verify_erasure_strict_pass_fail_plaintext_and_inconclusive() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key = Zeroizing::new([0x22u8; 32]);
    let active_kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://active".to_string(), &key_dir)
            .unwrap()
            .with_key("local://active", key),
    );
    let active_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            active_kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );

    let enc_path = dir.path().join("enc.parquet");
    let plain_path = dir.path().join("plain.parquet");
    write_encrypted_parquet(
        &enc_path,
        &active_cm,
        KeyMaterialFormat::Holonomy,
        "local://active",
        false,
    )
    .await;
    {
        let batch = make_batch();
        let file = std::fs::File::create(&plain_path).unwrap();
        let mut writer = ArrowWriter::try_new(file, batch.schema(), None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    let audit = AuditRingBuffer::new(16);
    let ctx = user_ctx();

    // 1. Plaintext file (0 encrypted columns) MUST fail closed with zero SHRED event.
    let plain_report = verify_post_erasure_unavailability(
        None,
        None,
        &active_cm,
        &audit,
        &ctx,
        &plain_path.to_string_lossy(),
        "gdpr_erasure",
        None,
    )
    .await
    .unwrap();
    assert!(!plain_report.passed);
    assert!(audit.is_empty());

    // 2. Active key still decryptable MUST fail with zero SHRED event.
    let active_report = verify_post_erasure_unavailability(
        None,
        None,
        &active_cm,
        &audit,
        &ctx,
        &enc_path.to_string_lossy(),
        "gdpr_erasure",
        None,
    )
    .await
    .unwrap();
    assert!(!active_report.passed);
    assert_eq!(active_report.still_decryptable, 1);
    assert_eq!(
        active_report.results[0].status,
        ColumnErasureStatus::StillDecryptable
    );
    assert!(audit.is_empty());

    // 3. Inconclusive IAM/transport error MUST fail with zero SHRED event.
    let inc_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            Arc::new(InconclusiveKms),
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );
    let inc_report = verify_post_erasure_unavailability(
        None,
        None,
        &inc_cm,
        &audit,
        &ctx,
        &enc_path.to_string_lossy(),
        "gdpr_erasure",
        None,
    )
    .await
    .unwrap();
    assert!(!inc_report.passed);
    assert_eq!(inc_report.inconclusive_errors, 1);
    assert!(audit.is_empty());

    // 4. Retired/missing key returns KeyUnavailable -> PASS + emits Action::Shred.
    let empty_kms =
        Arc::new(KeyfileKmsAdapter::from_key_dir("local://active".to_string(), &key_dir).unwrap());
    let retired_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            empty_kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );
    let pass_report = verify_post_erasure_unavailability(
        None,
        None,
        &retired_cm,
        &audit,
        &ctx,
        &enc_path.to_string_lossy(),
        "gdpr_erasure",
        Some("local://active"),
    )
    .await
    .unwrap();
    assert!(pass_report.passed);
    assert_eq!(pass_report.verified_unavailable, 1);
    let ev = audit.pop().expect("expected Action::Shred audit event");
    assert_eq!(ev.action, Action::Shred);
    assert_eq!(ev.business_purpose, "gdpr_erasure");
    assert_eq!(ev.trust_level, IdentityTrustLevel::Declared);

    // 5. PARE encrypted-footer file with retired key also verifies unavailable and emits SHRED.
    let pare_path = dir.path().join("pare_erasure.parquet");
    write_encrypted_parquet(
        &pare_path,
        &active_cm,
        KeyMaterialFormat::Holonomy,
        "local://active",
        true,
    )
    .await;
    let pare_report = verify_post_erasure_unavailability(
        None,
        None,
        &retired_cm,
        &audit,
        &ctx,
        &pare_path.to_string_lossy(),
        "gdpr_erasure",
        Some("local://active"),
    )
    .await
    .unwrap();
    assert!(pare_report.passed);
    assert_eq!(pare_report.results[0].column_name, "__footer__");
    assert_eq!(
        audit.pop().expect("expected SHRED for PARE").action,
        Action::Shred
    );
}
