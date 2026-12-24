use arrow::array::{Array, Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::auth::offline_token::{OfflineTokenClaims, issue_offline_token};
use holonomy_core::config::resolver::{
    ResolvedAuthConfig, ResolvedConfiguration, ResolvedPolicyConfig,
};
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::governance::simd_ops::compute_salted_hash_into;
use holonomy_core::ingestion::s3_client::{IngestionError, IngestionProvider, Predicate};
use holonomy_core::manager::read_orchestrator::ReadOrchestrator;
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::policy::manifest::PolicyEnvelope;
use holonomy_core::policy::signer::sign_manifest;
use holonomy_core::runtime::{build_engine_state_async, resolve_caller_context};
use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

#[derive(Clone, Default)]
struct MemStorage(Arc<Mutex<HashMap<String, Vec<u8>>>>);

#[async_trait::async_trait]
impl StorageUploader for MemStorage {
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
                    self.0.lock().unwrap().insert(key.to_string(), buf);
                    return Ok(());
                }
            }
        }
        Err("Missing Success".into())
    }
}

#[async_trait::async_trait]
impl IngestionProvider for MemStorage {
    async fn fetch_byte_range(
        &self,
        target: &str,
        range: std::ops::Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        let map = self.0.lock().unwrap();
        let data = map
            .get(target)
            .ok_or_else(|| IngestionError::ParseFailed(format!("missing {}", target)))?;
        let end = range.end.min(data.len());
        let start = range.start.min(end);
        Ok(Bytes::copy_from_slice(&data[start..end]))
    }

    async fn fetch_entire_file(&self, target: &str) -> Result<Bytes, IngestionError> {
        let map = self.0.lock().unwrap();
        map.get(target)
            .map(|d| Bytes::copy_from_slice(d))
            .ok_or_else(|| IngestionError::ParseFailed(format!("missing {}", target)))
    }

    async fn fetch_multiple_ranges(
        &self,
        target: &str,
        ranges: Vec<std::ops::Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        let map = self.0.lock().unwrap();
        let data = map
            .get(target)
            .ok_or_else(|| IngestionError::ParseFailed(format!("missing {}", target)))?;
        Ok(ranges
            .into_iter()
            .map(|r| {
                let end = r.end.min(data.len());
                let start = r.start.min(end);
                Bytes::copy_from_slice(&data[start..end])
            })
            .collect())
    }

    async fn fetch_parquet_metadata(
        &self,
        target: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        let bytes = self.fetch_entire_file(target).await?;
        let mut reader = parquet::file::metadata::ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            reader = reader.with_decryption_properties(Some(Arc::new(props)));
        }
        reader
            .parse_and_finish(&bytes)
            .map_err(IngestionError::Parquet)
    }
}

fn write_signed(dir: &std::path::Path, file_name: &str, sk: &[u8; 32], payload: &str) {
    let sig = sign_manifest(payload, sk).unwrap();
    let env = serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: payload.to_string(),
    })
    .unwrap();
    fs::write(dir.join(file_name), env).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_guardrail_only_end_to_end_masking_rls_sampling_and_oracles() {
    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[61u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let auth_sk = SigningKey::from_bytes(&[62u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());

    let policy_payload = r#"{
        "version": "1.0",
        "max_credential_ttl_secs": 3600,
        "encryption": { "mode": "guardrail_only" },
        "principals": {
            "analyst": {
                "global_row_filters": ["dept = 'eng'"],
                "column_masks": { "email": "HASH", "phone": "REDACT" },
                "sampling_cap": 2
            }
        }
    }"#;
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        policy_payload,
    );

    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };
    cfg.auth = ResolvedAuthConfig {
        provider: "signed_token".to_string(),
        public_key: auth_pk_hex,
        ..Default::default()
    };

    let state = build_engine_state_async(&cfg).await.unwrap();
    let storage = MemStorage::default();
    let target = "file:///eng/users.parquet";
    let contract = r#"{
        "name": "users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "dept", "type": "string", "required": true},
            {"name": "email", "type": "string", "required": true, "tags": ["pii"]},
            {"name": "phone", "type": "string", "required": true}
        ]
    }"#;

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("dept", DataType::Utf8, false),
        Field::new("email", DataType::Utf8, false),
        Field::new("phone", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int32Array::from(vec![1, 2, 3, 4])),
            Arc::new(StringArray::from(vec!["eng", "sales", "eng", "eng"])),
            Arc::new(StringArray::from(vec![
                "a@x.com", "b@x.com", "c@x.com", "d@x.com",
            ])),
            Arc::new(StringArray::from(vec!["111", "222", "333", "444"])),
        ],
    )
    .unwrap();

    let now = chrono::Utc::now().timestamp();
    let valid_jwt = issue_offline_token(
        &OfflineTokenClaims {
            sub: "alice".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: Some(vec!["analytics".to_string()]),
            iat: now - 5,
            exp: now + 1800,
        },
        &auth_sk.to_bytes(),
    )
    .unwrap();
    let user_ctx = resolve_caller_context(Some(&valid_jwt), Some(target), &cfg)
        .await
        .unwrap();
    assert_eq!(user_ctx.trust_level, IdentityTrustLevel::OfflineSigned);

    // 1. Write unencrypted Parquet via WriteOrchestrator
    let writer = WriteOrchestrator::from_engine_state(&state, Arc::new(storage.clone()));
    writer
        .write(&batch, target, Some("analytics"), &user_ctx, Some(contract))
        .await
        .unwrap();
    assert!(writer.sidecar_deks.is_empty());

    // 2. Eager read applies RLS + exact HASH + sampling_cap (3 eng rows -> capped to 2)
    let reader = ReadOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );
    let email_arr = reader
        .read(
            target,
            Some("analytics"),
            &user_ctx,
            "email",
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let email_str = email_arr.as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(email_str.len(), 2, "sampling_cap=2 must limit eager read");
    let mut hex_buf = [0u8; 64];
    assert_eq!(
        email_str.value(0),
        compute_salted_hash_into("a@x.com", &mut hex_buf)
    );
    assert_eq!(
        email_str.value(1),
        compute_salted_hash_into("c@x.com", &mut hex_buf)
    );

    // 3. Lazy scan applies RLS + HASH + REDACT + sampling_cap
    let scanner = ScanOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );
    let scan_reader = scanner
        .scan(
            vec![target.to_string()],
            Some("analytics"),
            &user_ctx,
            Some(vec![
                "id".to_string(),
                "email".to_string(),
                "phone".to_string(),
            ]),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let batches: Vec<RecordBatch> =
        tokio::task::spawn_blocking(move || scan_reader.collect::<Result<Vec<_>, _>>().unwrap())
            .await
            .unwrap();
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows, 2, "sampling_cap=2 must limit lazy scan");
    let phones = batches[0]
        .column_by_name("phone")
        .unwrap()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(phones.value(0), "***");

    // 4. Caller predicate on masked column fails closed (oracle prevention)
    let pred = Predicate::parse_filter("email = 'a@x.com'").unwrap();
    let oracle_err = scanner
        .scan(
            vec![target.to_string()],
            Some("analytics"),
            &user_ctx,
            Some(vec!["id".to_string()]),
            &[pred],
            None,
            None,
            None,
            None,
        )
        .await;
    assert!(oracle_err.is_err());

    // 5. Disallowed purpose & over-TTL credential fail closed
    assert!(
        reader
            .read(target, Some("billing"), &user_ctx, "id", None, None, None)
            .await
            .is_err()
    );
    let long_jwt = issue_offline_token(
        &OfflineTokenClaims {
            sub: "alice".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: Some(vec!["analytics".to_string()]),
            iat: now - 5,
            exp: now + 7200,
        },
        &auth_sk.to_bytes(),
    )
    .unwrap();
    let long_ctx = resolve_caller_context(Some(&long_jwt), Some(target), &cfg)
        .await
        .unwrap();
    assert!(
        reader
            .read(target, Some("analytics"), &long_ctx, "id", None, None, None)
            .await
            .is_err()
    );

    // 6. Omitted encryption block and Global required override fail closed under kms = none
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{"analyst":{}}}"#,
    );
    assert!(
        reader
            .read(target, Some("analytics"), &user_ctx, "id", None, None, None)
            .await
            .is_err()
    );

    fs::create_dir_all(policy_dir.path().join("eng")).unwrap();
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{"analyst":{}},"encryption":{"required_tags":["pii"]}}"#,
    );
    write_signed(
        policy_dir.path(),
        "eng/holonomy_policy.json",
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{"analyst":{}},"encryption":{"mode":"guardrail_only"}}"#,
    );
    assert!(
        scanner
            .scan(
                vec![target.to_string()],
                Some("analytics"),
                &user_ctx,
                Some(vec!["id".to_string()]),
                &[],
                None,
                None,
                None,
                None,
            )
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_kms_none_rejects_physically_encrypted_parquet_even_on_public_column() {
    let policy_dir = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let key_path = key_dir.path().join("k1.key");
    fs::write(&key_path, "aa".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let policy_sk = SigningKey::from_bytes(&[65u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let storage = MemStorage::default();
    let target = "file:///enc/secret.parquet";

    // Write encrypted Parquet using keyfile KMS
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{"analyst":{}},"encryption":{"required_tags":["pii"]}}"#,
    );
    let mut enc_cfg = ResolvedConfiguration::default();
    enc_cfg.kms.provider = "keyfile".to_string();
    enc_cfg.kms.key_id = "local://k1".to_string();
    enc_cfg.kms.key_file = key_path.to_string_lossy().to_string();
    enc_cfg.auth.provider = "declared".to_string();
    enc_cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex.clone(),
        ..Default::default()
    };
    let enc_state = build_engine_state_async(&enc_cfg).await.unwrap();
    let writer = WriteOrchestrator::from_engine_state(&enc_state, Arc::new(storage.clone()));
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int32Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["sec@x.com"])),
        ],
    )
    .unwrap();
    let contract = r#"{
        "name": "sec",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "email", "type": "string", "required": true, "tags": ["pii"]}
        ]
    }"#;
    let ctx = resolve_caller_context(Some("analyst"), Some(target), &enc_cfg)
        .await
        .unwrap();
    writer
        .write(&batch, target, Some("etl"), &ctx, Some(contract))
        .await
        .unwrap();

    // Switch policy to guardrail_only and kms = none -> MUST STILL refuse reading encrypted file!
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{"version":"1.0","principals":{"analyst":{}},"encryption":{"mode":"guardrail_only"}}"#,
    );
    let mut none_cfg = ResolvedConfiguration::default();
    none_cfg.kms.provider = "none".to_string();
    none_cfg.auth.provider = "declared".to_string();
    none_cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };
    let none_state = build_engine_state_async(&none_cfg).await.unwrap();
    let reader = ReadOrchestrator::new(
        none_state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        none_state.crypto_manager.clone(),
        none_state.policy_manager.clone(),
        none_state.governance_manager.clone(),
    );
    let err = reader
        .read(target, Some("etl"), &ctx, "id", None, None, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("cannot read an encrypted"),
        "unexpected error: {}",
        err
    );

    let scanner = ScanOrchestrator::new(
        none_state.audit_buffer.clone(),
        Arc::new(storage),
        none_state.crypto_manager.clone(),
        none_state.policy_manager.clone(),
        none_state.governance_manager.clone(),
    );
    let scan_err = scanner
        .scan(
            vec![target.to_string()],
            Some("etl"),
            &ctx,
            Some(vec!["id".to_string()]),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    assert!(
        scan_err.contains("cannot scan an encrypted"),
        "unexpected error: {}",
        scan_err
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_multi_target_scan_blocks_target2_encryption_and_tag_oracle() {
    use parquet::arrow::ArrowWriter;
    use parquet::file::metadata::KeyValue;
    use parquet::file::properties::WriterProperties;

    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[95u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{
            "version": "1.0",
            "principals": {
                "analyst": {
                    "tag_masks": { "pii": "REDACT" }
                }
            },
            "encryption": { "mode": "guardrail_only" }
        }"#,
    );

    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.auth.provider = "declared".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };
    let state = build_engine_state_async(&cfg).await.unwrap();
    let ctx = resolve_caller_context(Some("analyst"), None, &cfg)
        .await
        .unwrap();

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["a@x.com", "b@x.com"])),
        ],
    )
    .unwrap();

    // Target 1: NO holonomy.tags.email metadata
    let mut t1_bytes = Vec::new();
    {
        let mut w = ArrowWriter::try_new(&mut t1_bytes, schema.clone(), None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }
    // Target 2: carries holonomy.tags.email = pii
    let mut t2_bytes = Vec::new();
    {
        let props = WriterProperties::builder()
            .set_key_value_metadata(Some(vec![KeyValue::new(
                "holonomy.tags.email".to_string(),
                "pii".to_string(),
            )]))
            .build();
        let mut w = ArrowWriter::try_new(&mut t2_bytes, schema.clone(), Some(props)).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }

    let storage = MemStorage::default();
    storage
        .0
        .lock()
        .unwrap()
        .insert("file:///t1.parquet".to_string(), t1_bytes);
    storage
        .0
        .lock()
        .unwrap()
        .insert("file:///t2.parquet".to_string(), t2_bytes);

    let scanner = ScanOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );
    let reader = scanner
        .scan(
            vec![
                "file:///t1.parquet".to_string(),
                "file:///t2.parquet".to_string(),
            ],
            Some("etl"),
            &ctx,
            Some(vec!["id".to_string()]),
            &[Predicate::Eq {
                column: "email".to_string(),
                value: holonomy_core::ingestion::s3_client::PredicateValue::String(
                    "a@x.com".to_string(),
                ),
            }],
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let collected: Result<Vec<RecordBatch>, _> =
        tokio::task::spawn_blocking(move || reader.collect())
            .await
            .unwrap();
    let err_msg = collected.unwrap_err().to_string();
    assert!(
        err_msg.contains("Caller filter on masked column"),
        "expected target-2 oracle block, got: {}",
        err_msg
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_iceberg_guardrail_only_blocks_parquet_kv_tags_and_caller_filter_columns() {
    use parquet::arrow::ArrowWriter;
    use parquet::file::metadata::KeyValue;
    use parquet::file::properties::WriterProperties;

    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[96u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{
            "version": "1.0",
            "principals": {
                "analyst": {
                    "tag_masks": { "pii": "REDACT" }
                }
            },
            "encryption": { "mode": "guardrail_only" }
        }"#,
    );

    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.auth.provider = "declared".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };
    let state = build_engine_state_async(&cfg).await.unwrap();
    let ctx = resolve_caller_context(Some("analyst"), None, &cfg)
        .await
        .unwrap();

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["sec@x.com"])),
        ],
    )
    .unwrap();
    let mut data_bytes = Vec::new();
    {
        let props = WriterProperties::builder()
            .set_key_value_metadata(Some(vec![KeyValue::new(
                "holonomy.tags.email".to_string(),
                "pii".to_string(),
            )]))
            .build();
        let mut w = ArrowWriter::try_new(&mut data_bytes, schema.clone(), Some(props)).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }

    let storage = MemStorage::default();
    storage
        .0
        .lock()
        .unwrap()
        .insert("file:///iceberg/d1.parquet".to_string(), data_bytes);

    let scanner = ScanOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );

    // Case A: Catalog-pushed filter on `email` (caller_filter_columns) with NO contract tags (Parquet KV only!)
    let plan = holonomy_core::table::scan_task::IcebergScanPlan {
        table_identifier: "db.events".to_string(),
        table_location: "file:///iceberg".to_string(),
        table_schema: schema.clone(),
        projected_columns: Some(vec!["id".to_string()]),
        predicates: vec![],
        caller_filter_columns: vec!["email".to_string()],
        vended_credentials: None,
        tasks: vec![holonomy_core::table::scan_task::IcebergScanTask {
            data_file_path: "file:///iceberg/d1.parquet".to_string(),
            file_size_in_bytes: Some(0),
            residual_filter: None,
            residual_predicates: vec![],
            delete_files: vec![],
        }],
    };
    let reader = scanner
        .scan_iceberg_table(plan, Some("etl"), &ctx, None, None, None)
        .await
        .unwrap();
    let res: Result<Vec<RecordBatch>, _> = tokio::task::spawn_blocking(move || reader.collect())
        .await
        .unwrap();
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("Caller filter on masked column"),
        "expected Iceberg KV-tag caller_filter_columns block, got: {}",
        err
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_unparseable_row_filters_and_missing_column_null_fill_cap_and_audit() {
    use parquet::arrow::ArrowWriter;

    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[97u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let storage = MemStorage::default();

    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int32, false)]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int32Array::from(vec![1, 2, 3, 4, 5]))],
    )
    .unwrap();
    let mut bytes = Vec::new();
    {
        let mut w = ArrowWriter::try_new(&mut bytes, schema.clone(), None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }
    storage
        .0
        .lock()
        .unwrap()
        .insert("file:///rls/data.parquet".to_string(), bytes);

    // 1. Unparseable global_row_filters MUST fail closed on read() and scan()
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{
            "version": "1.0",
            "principals": {
                "analyst": { "global_row_filters": ["not a valid predicate"] }
            },
            "encryption": { "mode": "guardrail_only" }
        }"#,
    );
    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.auth.provider = "declared".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex.clone(),
        ..Default::default()
    };
    let state = build_engine_state_async(&cfg).await.unwrap();
    let ctx = resolve_caller_context(Some("analyst"), None, &cfg)
        .await
        .unwrap();
    let reader = ReadOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );
    let r_err = reader
        .read(
            "file:///rls/data.parquet",
            Some("etl"),
            &ctx,
            "id",
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        r_err.to_string().contains("Unparseable global row filter"),
        "got: {}",
        r_err
    );

    let scanner = ScanOrchestrator::new(
        state.audit_buffer.clone(),
        Arc::new(storage.clone()),
        state.crypto_manager.clone(),
        state.policy_manager.clone(),
        state.governance_manager.clone(),
    );
    let s_err = scanner
        .scan(
            vec!["file:///rls/data.parquet".to_string()],
            Some("etl"),
            &ctx,
            Some(vec!["id".to_string()]),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
    assert!(
        s_err.contains("Unparseable global row filter"),
        "got: {}",
        s_err
    );

    // 2. Missing-column null-fill MUST honor sampling_cap and emit AuditEvent
    write_signed(
        policy_dir.path(),
        "holonomy_master_policy.json",
        &policy_sk.to_bytes(),
        r#"{
            "version": "1.0",
            "principals": {
                "analyst": { "sampling_cap": 2 }
            },
            "encryption": { "mode": "guardrail_only" }
        }"#,
    );
    let contract = r#"{
        "name": "data",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "new_col", "type": "string", "required": false}
        ]
    }"#;
    let out = reader
        .read(
            "file:///rls/data.parquet",
            Some("etl"),
            &ctx,
            "new_col",
            Some(contract),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        out.len(),
        2,
        "missing-column null-fill must honor sampling_cap"
    );
    let ev = state
        .audit_buffer
        .pop()
        .expect("missing-column null-fill must emit an AuditEvent");
    assert_eq!(ev.accessed_columns, Some(vec!["new_col".to_string()]));
}

#[test]
fn test_nested_schema_leaf_encryption_check_across_all_row_groups() {
    use parquet::arrow::ArrowWriter;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    let nested_field = Field::new(
        "meta",
        DataType::Struct(
            vec![
                Field::new("a", DataType::Int32, false),
                Field::new("b", DataType::Utf8, false),
            ]
            .into(),
        ),
        false,
    );
    let schema = Arc::new(Schema::new(vec![
        nested_field,
        Field::new("secret", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(arrow::array::StructArray::from(vec![
                (
                    Arc::new(Field::new("a", DataType::Int32, false)),
                    Arc::new(Int32Array::from(vec![1])) as Arc<dyn Array>,
                ),
                (
                    Arc::new(Field::new("b", DataType::Utf8, false)),
                    Arc::new(StringArray::from(vec!["x"])) as Arc<dyn Array>,
                ),
            ])),
            Arc::new(StringArray::from(vec!["val"])),
        ],
    )
    .unwrap();
    let mut bytes = Vec::new();
    {
        let mut w = ArrowWriter::try_new(&mut bytes, schema, None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }
    let reader = SerializedFileReader::new(Bytes::from(bytes)).unwrap();
    let meta = reader.metadata();
    assert_eq!(
        holonomy_core::manager::parquet_leaf_indices_for_column(
            meta.file_metadata().schema_descr(),
            "meta"
        ),
        vec![0, 1]
    );
    assert_eq!(
        holonomy_core::manager::parquet_leaf_indices_for_column(
            meta.file_metadata().schema_descr(),
            "secret"
        ),
        vec![2]
    );
    assert!(!holonomy_core::manager::is_parquet_column_physically_encrypted(meta, "secret"));
}
