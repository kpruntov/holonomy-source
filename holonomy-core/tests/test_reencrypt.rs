use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use holonomy_core::audit::ring_buffer::{Action, AuditRingBuffer};
use holonomy_core::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::local_kms::keyfile::KeyfileKmsAdapter;
use holonomy_core::manager::crypto_manager::{CryptoManager, NoneKmsProvider};
use holonomy_core::manager::reencrypt::{
    OutputKeyMaterialFormat, ReencryptContext, ReencryptOptions, reencrypt_dataset,
};
use holonomy_core::manager::sidecar::{SidecarKeyEntry, SidecarMetadata};
use holonomy_core::schema::key_boundaries::{KeyBoundaryFormat, inspect_file_key_boundaries};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::metadata::KeyValue;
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
            Arc::new(Int64Array::from(vec![10, 20])),
            Arc::new(StringArray::from(vec![
                "alice@example.com",
                "bob@example.com",
            ])),
        ],
    )
    .unwrap()
}

fn user_ctx() -> UserContext {
    UserContext {
        sub: Some("ops@example.com".to_string()),
        client_id: None,
        email: Some("ops@example.com".to_string()),
        principals: vec!["platform".to_string()],
        trust_level: IdentityTrustLevel::Declared,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_reencrypt_preserves_values_metadata_and_refreshes_sidecar_and_guards() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let old_key = Zeroizing::new([0x33u8; 32]);
    let new_key = Zeroizing::new([0x44u8; 32]);

    let old_kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://old_kek".to_string(), &key_dir)
            .unwrap()
            .with_key("local://old_kek", old_key.clone()),
    );
    let old_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            old_kms.clone(),
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );

    let src_dir = dir.path().join("src_ds");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src_file = src_dir.join("part.parquet");
    let ds_name = "part";
    let footer_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &old_cm,
        ds_name,
        "ingest",
        "__footer__",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://old_kek"),
    )
    .await
    .unwrap();
    let email_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &old_cm,
        ds_name,
        "ingest",
        "email",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://old_kek"),
    )
    .await
    .unwrap();
    let mut col_deks = HashMap::new();
    let mut wrapped_col_deks = HashMap::new();
    col_deks.insert("email".to_string(), email_dek.plaintext);
    wrapped_col_deks.insert("email".to_string(), email_dek.wrapped.clone());
    let encryptor = PmeEncryptor::new(
        ds_name.to_string(),
        footer_dek.plaintext,
        footer_dek.wrapped,
        col_deks,
        wrapped_col_deks,
    )
    .with_master_key_id(Some("local://old_kek".to_string()));
    let props = encryptor
        .get_writer_properties_builder()
        .set_key_value_metadata(Some(vec![KeyValue::new(
            "holonomy.tags.email".to_string(),
            Some("pii".to_string()),
        )]))
        .build();
    let batch = make_batch();
    let f = std::fs::File::create(&src_file).unwrap();
    let mut w = ArrowWriter::try_new(f, batch.schema(), Some(props)).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();

    // Write initial sidecar with old_kek.
    let sidecar = SidecarMetadata {
        version: "1.0".to_string(),
        keys: vec![SidecarKeyEntry {
            purpose: "ingest".to_string(),
            column: "email".to_string(),
            wrapped_dek: "OLD_WRAPPED".to_string(),
            master_key_id: Some("local://old_kek".to_string()),
            aad: None,
        }],
    };
    std::fs::write(
        src_dir.join("_holonomy_keys.json"),
        serde_json::to_vec_pretty(&sidecar).unwrap(),
    )
    .unwrap();

    // New primary KEK with old_kek registered as read-only fallback.
    let new_kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://new_kek".to_string(), &key_dir)
            .unwrap()
            .with_key("local://new_kek", new_key.clone()),
    );
    let new_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            new_kms.clone(),
            "keyfile",
            vec![("keyfile".to_string(), old_kms)],
            900,
        )
        .unwrap(),
    );

    let audit = AuditRingBuffer::new(16);
    let uctx = user_ctx();
    let empty_aliases = HashMap::new();
    let ctx = ReencryptContext {
        s3_client: None,
        reqwest_client: None,
        crypto_manager: &new_cm,
        policy_manager: None,
        audit_buffer: &audit,
        user_ctx: &uctx,
        default_kms_key_id: Some("local://new_kek"),
        kms_key_aliases: &empty_aliases,
        storage_endpoint: None,
        storage_region: None,
        is_mock_kms: false,
        is_mock_auth: false,
    };

    // 1. Refuse canonical self-overwrite without --in-place.
    let self_err = reencrypt_dataset(
        &ctx,
        &ReencryptOptions {
            target_uri: src_file.to_string_lossy().to_string(),
            output_uri: Some(format!("file://{}", src_file.to_string_lossy())),
            in_place: false,
            purpose: "key_rotation".to_string(),
            key_material_format: OutputKeyMaterialFormat::Auto,
        },
    )
    .await
    .unwrap_err();
    assert!(self_err.contains("--in-place"));

    // 1b. Refuse nested --out directory inside source directory without --in-place.
    let nested_err = reencrypt_dataset(
        &ctx,
        &ReencryptOptions {
            target_uri: src_dir.to_string_lossy().to_string(),
            output_uri: Some(src_dir.join("sub").to_string_lossy().to_string()),
            in_place: false,
            purpose: "key_rotation".to_string(),
            key_material_format: OutputKeyMaterialFormat::Auto,
        },
    )
    .await
    .unwrap_err();
    assert!(nested_err.contains("--in-place"));

    // 2. Refuse kms.provider = "none".
    let none_cm = Arc::new(CryptoManager::new(
        Arc::new(DekCache::new(Duration::from_secs(900))),
        Arc::new(NoneKmsProvider),
    ));
    let none_ctx = ReencryptContext {
        s3_client: None,
        reqwest_client: None,
        crypto_manager: &none_cm,
        policy_manager: None,
        audit_buffer: &audit,
        user_ctx: &uctx,
        default_kms_key_id: None,
        kms_key_aliases: &empty_aliases,
        storage_endpoint: None,
        storage_region: None,
        is_mock_kms: false,
        is_mock_auth: false,
    };
    assert!(
        reencrypt_dataset(
            &none_ctx,
            &ReencryptOptions {
                target_uri: src_file.to_string_lossy().to_string(),
                output_uri: Some(
                    dir.path()
                        .join("nope.parquet")
                        .to_string_lossy()
                        .to_string()
                ),
                in_place: false,
                purpose: "key_rotation".to_string(),
                key_material_format: OutputKeyMaterialFormat::Auto,
            },
        )
        .await
        .is_err()
    );

    // 3. Re-encrypt in-place, switching to new_kek without fallback needed afterwards.
    let summary = reencrypt_dataset(
        &ctx,
        &ReencryptOptions {
            target_uri: src_dir.to_string_lossy().to_string(),
            output_uri: None,
            in_place: true,
            purpose: "key_rotation".to_string(),
            key_material_format: OutputKeyMaterialFormat::Auto,
        },
    )
    .await
    .unwrap();
    assert_eq!(summary.files_reencrypted, 1);
    assert_eq!(summary.total_rows, 2);

    // Inspect re-encrypted file: now uses local://new_kek.
    let boundary = inspect_file_key_boundaries(None, None, &src_file.to_string_lossy())
        .await
        .unwrap();
    assert_eq!(
        boundary.footer_key_format,
        Some(KeyBoundaryFormat::HolonomyV2)
    );
    assert_eq!(
        boundary.footer_master_key_id.as_deref(),
        Some("local://new_kek")
    );

    // Verify sidecar was refreshed (no stale old_kek entry for key_rotation/email).
    let updated_sidecar: SidecarMetadata =
        serde_json::from_slice(&std::fs::read(src_dir.join("_holonomy_keys.json")).unwrap())
            .unwrap();
    assert!(
        updated_sidecar
            .keys
            .iter()
            .all(|k| k.master_key_id.as_deref() == Some("local://new_kek"))
    );

    // Decrypt using ONLY new_kek (zero fallback!) and verify exact unmasked values + KV metadata.
    let new_only_cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            new_kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );
    let mut aad = BTreeMap::new();
    aad.insert("tool".to_string(), "holonomy".to_string());
    aad.insert("dataset".to_string(), ds_name.to_string());
    let dec_props = new_only_cm
        .get_decryption_properties(Some(aad), Some("ops@example.com".to_string()))
        .unwrap();
    let raw = Bytes::from(std::fs::read(&src_file).unwrap());
    let builder = ParquetRecordBatchReaderBuilder::try_new_with_options(
        raw,
        ArrowReaderOptions::new().with_file_decryption_properties(dec_props),
    )
    .unwrap();
    let kv = builder
        .metadata()
        .file_metadata()
        .key_value_metadata()
        .unwrap();
    assert!(
        kv.iter()
            .any(|item| item.key == "holonomy.tags.email" && item.value.as_deref() == Some("pii"))
    );
    let batches: Vec<_> = builder.build().unwrap().map(|r| r.unwrap()).collect();
    let emails = batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(emails.value(0), "alice@example.com");
    assert_eq!(emails.value(1), "bob@example.com");

    // Audit event recorded.
    let ev = audit.pop().expect("expected Action::Write audit event");
    assert_eq!(ev.action, Action::Write);
    assert_eq!(ev.business_purpose, "key_rotation");

    // 4. Refuse zero-encrypted-column plaintext file.
    let plain_file = dir.path().join("plain.parquet");
    {
        let p_schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
        let p_batch =
            RecordBatch::try_new(p_schema.clone(), vec![Arc::new(Int64Array::from(vec![1]))])
                .unwrap();
        let pf = std::fs::File::create(&plain_file).unwrap();
        let mut pw = ArrowWriter::try_new(pf, p_schema, None).unwrap();
        pw.write(&p_batch).unwrap();
        pw.close().unwrap();
    }
    let plain_err = reencrypt_dataset(
        &ctx,
        &ReencryptOptions {
            target_uri: plain_file.to_string_lossy().to_string(),
            output_uri: Some(
                dir.path()
                    .join("plain_out.parquet")
                    .to_string_lossy()
                    .to_string(),
            ),
            in_place: false,
            purpose: "key_rotation".to_string(),
            key_material_format: OutputKeyMaterialFormat::Auto,
        },
    )
    .await
    .unwrap_err();
    assert!(plain_err.contains("zero encrypted columns"));

    // 5. PARE encrypted-footer source preserves PARE footer mode & field_id metadata on reencrypt.
    let pare_src = dir.path().join("pare_src.parquet");
    let pare_dst = dir.path().join("pare_dst.parquet");
    let pare_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false).with_metadata(HashMap::from([(
            "PARQUET:field_id".to_string(),
            "42".to_string(),
        )])),
        Field::new("email", DataType::Utf8, false).with_metadata(HashMap::from([(
            "PARQUET:field_id".to_string(),
            "99".to_string(),
        )])),
    ]));
    let pare_batch = RecordBatch::try_new(
        pare_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![7])),
            Arc::new(StringArray::from(vec!["pare@example.com"])),
        ],
    )
    .unwrap();
    let f_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &old_cm,
        "pare_src",
        "ingest",
        "__footer__",
        "ops@example.com",
        KeyMaterialFormat::Holonomy,
        Some("local://old_kek"),
    )
    .await
    .unwrap();
    let e_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &old_cm,
        "pare_src",
        "ingest",
        "email",
        "ops@example.com",
        KeyMaterialFormat::Holonomy,
        Some("local://old_kek"),
    )
    .await
    .unwrap();
    let pare_props = PmeEncryptor::new(
        "pare_src".to_string(),
        f_dek.plaintext,
        f_dek.wrapped,
        HashMap::from([("email".to_string(), e_dek.plaintext)]),
        HashMap::from([("email".to_string(), e_dek.wrapped)]),
    )
    .with_encrypt_footer(true)
    .with_master_key_id(Some("local://old_kek".to_string()))
    .get_writer_properties_builder()
    .build();
    let pf = std::fs::File::create(&pare_src).unwrap();
    let mut pw = ArrowWriter::try_new(pf, pare_schema, Some(pare_props)).unwrap();
    pw.write(&pare_batch).unwrap();
    pw.close().unwrap();

    reencrypt_dataset(
        &ctx,
        &ReencryptOptions {
            target_uri: pare_src.to_string_lossy().to_string(),
            output_uri: Some(pare_dst.to_string_lossy().to_string()),
            in_place: false,
            purpose: "key_rotation".to_string(),
            key_material_format: OutputKeyMaterialFormat::Auto,
        },
    )
    .await
    .unwrap();

    let pare_boundary = inspect_file_key_boundaries(None, None, &pare_dst.to_string_lossy())
        .await
        .unwrap();
    assert!(pare_boundary.encrypted_footer);
    assert_eq!(
        pare_boundary.footer_master_key_id.as_deref(),
        Some("local://new_kek")
    );
    let mut p_aad = BTreeMap::new();
    p_aad.insert("tool".to_string(), "holonomy".to_string());
    p_aad.insert("dataset".to_string(), "pare_src".to_string());
    let p_dec = new_only_cm
        .get_decryption_properties(Some(p_aad), Some("ops@example.com".to_string()))
        .unwrap();
    let p_builder = ParquetRecordBatchReaderBuilder::try_new_with_options(
        Bytes::from(std::fs::read(&pare_dst).unwrap()),
        ArrowReaderOptions::new().with_file_decryption_properties(p_dec),
    )
    .unwrap();
    assert_eq!(
        p_builder
            .schema()
            .field(0)
            .metadata()
            .get("PARQUET:field_id")
            .map(String::as_str),
        Some("42")
    );
    assert_eq!(
        p_builder
            .schema()
            .field(1)
            .metadata()
            .get("PARQUET:field_id")
            .map(String::as_str),
        Some("99")
    );
}
