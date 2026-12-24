use arrow::array::{Array, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use holonomy_core::audit::ring_buffer::AuditRingBuffer;
use holonomy_core::auth::jwt_validator::UserContext;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::ingestion::s3_client::{
    IngestionError, IngestionProvider, Predicate, PredicateValue,
};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::table::field_mapping::PARQUET_FIELD_ID_META_KEY;
use holonomy_core::table::puffin_dv::encode_puffin_file_with_dv;
use holonomy_core::table::scan_task::{
    DeleteFileKind, IcebergDeleteFile, IcebergScanPlan, IcebergScanTask,
};
use parquet::arrow::ArrowWriter;
use parquet::file::properties::WriterVersion;
use roaring::RoaringTreemap;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;
use zeroize::Zeroizing;

struct MemoryStorage {
    files: HashMap<String, Bytes>,
}

#[async_trait]
impl IngestionProvider for MemoryStorage {
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        let data = self
            .files
            .get(url)
            .ok_or_else(|| IngestionError::ParseFailed(format!("Not found: {}", url)))?;
        let end = range.end.min(data.len());
        Ok(data.slice(range.start..end))
    }

    async fn fetch_entire_file(&self, url: &str) -> Result<Bytes, IngestionError> {
        self.files
            .get(url)
            .cloned()
            .ok_or_else(|| IngestionError::ParseFailed(format!("Not found: {}", url)))
    }

    async fn fetch_multiple_ranges(
        &self,
        url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            out.push(self.fetch_byte_range(url, r).await?);
        }
        Ok(out)
    }

    async fn fetch_parquet_metadata(
        &self,
        url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        let data = self.fetch_entire_file(url).await?;
        let mut reader = parquet::file::metadata::ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            reader = reader.with_decryption_properties(Some(Arc::new(props)));
        }
        reader
            .parse_and_finish(&data)
            .map_err(IngestionError::Parquet)
    }
}

struct EchoKms;

#[async_trait]
impl KmsProvider for EchoKms {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Ok(wrapped_dek_ciphertext
            .strip_prefix(b"wrapped:")
            .unwrap_or(wrapped_dek_ciphertext)
            .to_vec())
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = b"wrapped:".to_vec();
        out.extend_from_slice(key);
        Ok(out)
    }
}

struct StaticPolicyProvider(HashMap<String, Vec<(PolicyLevel, String)>>);

impl PolicyProvider for StaticPolicyProvider {
    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        self.0
            .get(target)
            .cloned()
            .ok_or_else(|| PolicyError::DiscoveryFailed(target.to_string()))
    }
}

struct StaticContractProvider(HashMap<String, String>);

impl SchemaRegistryProvider for StaticContractProvider {
    fn resolve_contract(&self, target: &str) -> Option<String> {
        self.0.get(target).cloned()
    }
}

fn field_with_id(name: &str, dt: DataType, nullable: bool, field_id: i32) -> Field {
    let mut meta = HashMap::new();
    meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), field_id.to_string());
    Field::new(name, dt, nullable).with_metadata(meta)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_iceberg_planned_scan_pruned_rg_positional_deletes_masking_and_sampling() {
    let table_location = "s3://lake/warehouse/analytics/users";
    let data_uri = "s3://lake/warehouse/analytics/users/data/00000.parquet";

    // Historical file schema with `cust_email` (field_id=2) and 2 row groups (2 rows each)
    let file_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("cust_email", DataType::Utf8, false, 2),
    ]));
    let batch1 = RecordBatch::try_new(
        file_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["u1@x.com", "u2@x.com"])),
        ],
    )
    .unwrap();
    let batch2 = RecordBatch::try_new(
        file_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![10, 11])),
            Arc::new(StringArray::from(vec!["u10@x.com", "u11@x.com"])),
        ],
    )
    .unwrap();

    let mut col_deks = HashMap::new();
    col_deks.insert(
        "cust_email".to_string(),
        Zeroizing::new(b"fedcba9876543210".to_vec()),
    );
    let mut wrapped_col_deks = HashMap::new();
    wrapped_col_deks.insert(
        "cust_email".to_string(),
        b"wrapped:fedcba9876543210".to_vec(),
    );
    let encryptor = PmeEncryptor::new(
        "analytics.users".to_string(),
        Zeroizing::new(b"0123456789abcdef".to_vec()),
        b"wrapped:0123456789abcdef".to_vec(),
        col_deks,
        wrapped_col_deks,
    )
    .with_pkmt1_master_key_id("arn:aws:kms:us-east-1:123:key/users");

    let mut parquet_buf = Vec::new();
    let props = encryptor
        .get_writer_properties_builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_max_row_group_row_count(Some(2))
        .build();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_buf, file_schema, Some(props)).unwrap();
        writer.write(&batch1).unwrap();
        writer.flush().unwrap();
        writer.write(&batch2).unwrap();
        writer.close().unwrap();
    }

    // Puffin DV deletes row position 2 (i.e. id=10 inside RG 1), plus pos 0 inside pruned RG 0
    let mut dv_map = RoaringTreemap::new();
    dv_map.insert(0);
    dv_map.insert(2);
    let puffin_uri = "s3://lake/warehouse/analytics/users/data/dv.puffin";
    let puffin_bytes = Bytes::from(encode_puffin_file_with_dv(data_uri, &dv_map).unwrap());

    let mut files = HashMap::new();
    files.insert(data_uri.to_string(), Bytes::from(parquet_buf));
    files.insert(puffin_uri.to_string(), puffin_bytes);
    let s3_client: Arc<dyn IngestionProvider> = Arc::new(MemoryStorage { files });

    // Signed policy requiring PII encryption, REDACT mask for analyst, and sampling_cap=1
    let signing_key = SigningKey::from_bytes(&rand::random());
    let manifest_json = json!({
        "version": "1.0",
        "principals": {
            "analyst": {
                "tag_masks": { "pii": "REDACT" },
                "sampling_cap": 1
            }
        },
        "encryption": {
            "required_tags": ["pii"],
            "required_columns": ["email"]
        }
    });
    let payload = serde_json::to_string(&manifest_json).unwrap();
    let sig = signing_key.sign(payload.as_bytes());
    let envelope = serde_json::to_string(&PolicyEnvelope {
        signature: hex::encode(sig.to_bytes()),
        payload,
    })
    .unwrap();

    let mut policy_entries = HashMap::new();
    policy_entries.insert(
        format!("{}/__table__", table_location),
        vec![(PolicyLevel::Local, envelope)],
    );
    let policy_manager = Arc::new(PolicyManager::with_public_key(
        Arc::new(StaticPolicyProvider(policy_entries)),
        signing_key.verifying_key().to_bytes(),
    ));

    let contract_json = json!({
        "name": "analytics.users",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int64", "required": true },
            { "name": "email", "type": "string", "required": true, "tags": ["pii"] },
            { "name": "country", "type": "string", "required": false }
        ]
    })
    .to_string();
    let mut contract_entries = HashMap::new();
    contract_entries.insert(table_location.to_string(), contract_json);
    let gov_manager = Arc::new(GovernanceManager::new(Arc::new(StaticContractProvider(
        contract_entries,
    ))));

    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(EchoKms),
    ));
    let audit_buffer = Arc::new(AuditRingBuffer::new(64));

    let orchestrator = ScanOrchestrator::new(
        audit_buffer.clone(),
        s3_client,
        crypto_manager,
        policy_manager,
        gov_manager,
    );

    // Evolved target schema renames `cust_email` -> `email` (field_id=2) and adds `country` (field_id=3)
    let table_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("email", DataType::Utf8, false, 2),
        field_with_id("country", DataType::Utf8, true, 3),
    ]));

    let plan = IcebergScanPlan {
        table_identifier: "analytics.users".to_string(),
        table_location: table_location.to_string(),
        table_schema,
        tasks: vec![IcebergScanTask {
            data_file_path: data_uri.to_string(),
            file_size_in_bytes: None,
            delete_files: vec![IcebergDeleteFile {
                path: puffin_uri.to_string(),
                kind: DeleteFileKind::DeletionVector,
                equality_field_ids: vec![],
                content_offset: None,
                content_size_in_bytes: None,
                referenced_data_file: Some(data_uri.to_string()),
            }],
            residual_filter: None,
            residual_predicates: Vec::new(),
        }],
        vended_credentials: None,
        projected_columns: None,
        // Prunes RG 0 (`id` 1..2) leaving only RG 1 (`id` 10..11, global rows 2..3)
        predicates: vec![Predicate::Gt {
            column: "id".to_string(),
            value: PredicateValue::Int64(5),
        }],
        caller_filter_columns: vec![],
    };

    let user_ctx = UserContext {
        sub: Some("user_1".to_string()),
        client_id: None,
        email: None,
        principals: vec!["analyst".to_string()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: HashMap::new(),
        ..Default::default()
    };

    let reader = orchestrator
        .scan_iceberg_table(plan, Some("analytics"), &user_ctx, None, None, None)
        .await
        .unwrap();

    let batches: Vec<RecordBatch> =
        tokio::task::spawn_blocking(move || reader.collect::<Result<Vec<_>, _>>().unwrap())
            .await
            .unwrap();
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();

    // Pos 2 (id=10) MUST be deleted by Puffin DV even though RG 0 was pruned!
    // Pos 3 (id=11) survives MoR deletes and satisfies `sampling_cap=1` cleanly!
    assert_eq!(total_rows, 1);
    let batch = &batches[0];
    let ids = batch
        .column(0)
        .as_any()
        .downcast_ref::<Int64Array>()
        .unwrap();
    assert_eq!(ids.value(0), 11);

    let emails = batch
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(emails.value(0), "***");

    let countries = batch
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert!(countries.is_null(0));

    let event = audit_buffer.pop().expect("Scan should emit audit event");
    assert!(event.file_signature.contains("iceberg://analytics.users"));
    assert!(audit_buffer.pop().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_iceberg_scan_rbac_contract_precedence_and_hidden_dlp_fail_closed() {
    let table_location = "s3://lake/warehouse/analytics/plain_tbl";
    let data_uri = "s3://lake/warehouse/analytics/plain_tbl/data/00000.parquet";

    let file_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("secret_col", DataType::Utf8, false, 2),
    ]));
    let batch = RecordBatch::try_new(
        file_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["s1", "s2"])),
        ],
    )
    .unwrap();
    let mut parquet_buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_buf, file_schema.clone(), None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    let mut files = HashMap::new();
    files.insert(data_uri.to_string(), Bytes::from(parquet_buf));
    let s3_client: Arc<dyn IngestionProvider> = Arc::new(MemoryStorage { files });

    let signing_key = SigningKey::from_bytes(&rand::random());
    let soft_location = "s3://lake/warehouse/analytics/soft_tbl";
    let unparseable_location = "s3://lake/warehouse/analytics/bad_filter_tbl";

    let sign_manifest = |m: serde_json::Value| {
        let payload = serde_json::to_string(&m).unwrap();
        let sig = signing_key.sign(payload.as_bytes());
        serde_json::to_string(&PolicyEnvelope {
            signature: hex::encode(sig.to_bytes()),
            payload,
        })
        .unwrap()
    };

    let soft_env = sign_manifest(json!({
        "version": "1.0",
        "principals": {
            "analyst": { "sampling_cap": 10 },
            "auditor": { "sampling_cap": 10 }
        }
    }));
    let dlp_env = sign_manifest(json!({
        "version": "1.0",
        "principals": {
            "analyst": {
                "global_row_filters": ["secret_col == 's1'"],
                "tag_masks": { "pii": "REDACT" }
            }
        },
        "encryption": { "required_tags": ["pii"] }
    }));
    let bad_filter_env = sign_manifest(json!({
        "version": "1.0",
        "principals": {
            "analyst": { "global_row_filters": ["unparseable_syntax_here"] }
        }
    }));

    let mut policy_entries = HashMap::new();
    policy_entries.insert(
        format!("{}/__table__", soft_location),
        vec![(PolicyLevel::Local, soft_env)],
    );
    policy_entries.insert(
        format!("{}/__table__", table_location),
        vec![(PolicyLevel::Local, dlp_env)],
    );
    policy_entries.insert(
        format!("{}/__table__", unparseable_location),
        vec![(PolicyLevel::Local, bad_filter_env)],
    );
    let policy_manager = Arc::new(PolicyManager::with_public_key(
        Arc::new(StaticPolicyProvider(policy_entries)),
        signing_key.verifying_key().to_bytes(),
    ));

    // Canonical contract tags `secret_col` with mixed-case "PII"
    let canonical_contract = json!({
        "name": "analytics.plain_tbl",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int64", "required": true },
            { "name": "secret_col", "type": "string", "required": true, "tags": ["PII"] }
        ]
    })
    .to_string();
    let mut contracts = HashMap::new();
    contracts.insert(table_location.to_string(), canonical_contract);
    let gov_manager = Arc::new(GovernanceManager::new(Arc::new(StaticContractProvider(
        contracts,
    ))));

    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(EchoKms),
    ));
    let orchestrator = ScanOrchestrator::new(
        Arc::new(AuditRingBuffer::new(32)),
        s3_client,
        crypto_manager,
        policy_manager,
        gov_manager,
    );

    let make_plan = |loc: &str| IcebergScanPlan {
        table_identifier: "analytics.tbl".to_string(),
        table_location: loc.to_string(),
        table_schema: file_schema.clone(),
        tasks: vec![IcebergScanTask {
            data_file_path: data_uri.to_string(),
            file_size_in_bytes: None,
            delete_files: vec![],
            residual_filter: None,
            residual_predicates: Vec::new(),
        }],
        vended_credentials: None,
        projected_columns: Some(vec!["id".to_string()]), // notice secret_col is NOT projected
        predicates: vec![],
        caller_filter_columns: vec![],
    };

    // 1. Unauthorized role (no match) on ExplicitSoftMigration plaintext table MUST fail closed
    let no_role_user = UserContext {
        sub: Some("intruder".into()),
        client_id: None,
        email: None,
        principals: vec!["unknown_role".into()],
        extra: HashMap::new(),
        ..Default::default()
    };
    assert!(
        orchestrator
            .scan_iceberg_table(
                make_plan(soft_location),
                Some("analytics"),
                &no_role_user,
                None,
                None,
                None,
            )
            .await
            .is_err()
    );

    // 2. Ambiguous multiple roles without assumed_role MUST fail closed
    let multi_role_user = UserContext {
        sub: Some("dual".into()),
        client_id: None,
        email: None,
        principals: vec!["analyst".into(), "auditor".into()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: HashMap::new(),
        ..Default::default()
    };
    assert!(
        orchestrator
            .scan_iceberg_table(
                make_plan(soft_location),
                Some("analytics"),
                &multi_role_user,
                None,
                None,
                None,
            )
            .await
            .is_err()
    );

    // 3. Unparseable global_row_filters MUST fail closed
    let analyst_user = UserContext {
        sub: Some("user_a".into()),
        client_id: None,
        email: None,
        principals: vec!["analyst".into()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: HashMap::new(),
        ..Default::default()
    };
    assert!(
        orchestrator
            .scan_iceberg_table(
                make_plan(unparseable_location),
                Some("analytics"),
                &analyst_user,
                None,
                None,
                None,
            )
            .await
            .is_err()
    );

    // 4. Hidden plaintext sensitive RLS column (`secret_col` with tag "PII") MUST trigger
    // DataLeakPrevented even when NOT projected AND when caller passes an empty explicit contract!
    let empty_explicit_contract = json!({
        "name": "empty",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int64", "required": true },
            { "name": "secret_col", "type": "string", "required": true }
        ]
    })
    .to_string();
    let reader = orchestrator
        .scan_iceberg_table(
            make_plan(table_location),
            Some("analytics"),
            &analyst_user,
            Some(&empty_explicit_contract),
            None,
            None,
        )
        .await
        .unwrap();
    let stream_res: Result<Vec<RecordBatch>, _> =
        tokio::task::spawn_blocking(move || reader.collect())
            .await
            .unwrap();
    let err_msg = stream_res.unwrap_err().to_string();
    assert!(
        err_msg.contains("Data Leak Prevented"),
        "Expected DataLeakPrevented for hidden plaintext column with 'PII' tag, got: {}",
        err_msg
    );
}
