use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use holonomy_core::audit::ring_buffer::AuditRingBuffer;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::{KeyMaterialFormat, parse_key_material};
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::manager::write_orchestrator::{WriteError, WriteOrchestrator};
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::table::scan_task::IcebergTableWriteRequest;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::column_crypto_metadata::ColumnCryptoMetaData;
use parquet::file::metadata::ParquetMetaDataReader;
use rand_core::OsRng;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

struct MemoryUploader {
    uploaded: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

#[async_trait]
impl StorageUploader for MemoryUploader {
    async fn upload_stream(
        &self,
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut buf = Vec::new();
        let mut completed = false;
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(chunk) => buf.extend_from_slice(&chunk),
                StreamItem::Success => {
                    completed = true;
                    break;
                }
            }
        }
        if !completed {
            return Err("Upload aborted before StreamItem::Success".into());
        }
        self.uploaded.lock().unwrap().insert(key.to_string(), buf);
        Ok(())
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

fn sign_policy(signing_key: &SigningKey, manifest_json: serde_json::Value) -> String {
    let payload = serde_json::to_string(&manifest_json).unwrap();
    let signature = signing_key.sign(payload.as_bytes());
    serde_json::to_string(&PolicyEnvelope {
        signature: hex::encode(signature.to_bytes()),
        payload,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_table_write_embeds_field_ids_pkmt1_and_aborts_invalid_batches() {
    let table_location = "s3://lake/warehouse/analytics/orders";
    let target_file_uri = "s3://lake/warehouse/analytics/orders/data/part-00001.parquet";

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let required_env = sign_policy(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {},
            "encryption": { "required_tags": ["pii"] }
        }),
    );

    let soft_location = "s3://lake/warehouse/analytics/events";
    let soft_env = sign_policy(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {}
        }),
    );

    let mut policy_entries = HashMap::new();
    policy_entries.insert(
        format!("{}/__table__", table_location),
        vec![(PolicyLevel::Local, required_env)],
    );
    policy_entries.insert(
        format!("{}/__table__", soft_location),
        vec![(PolicyLevel::Local, soft_env)],
    );
    let policy_manager = Arc::new(PolicyManager::with_public_key(
        Arc::new(StaticPolicyProvider(policy_entries)),
        signing_key.verifying_key().to_bytes(),
    ));

    let orders_contract = json!({
        "name": "analytics.orders",
        "version": "1.0",
        "columns": [
            { "name": "order_id", "type": "int64", "required": true },
            { "name": "customer_email", "type": "string", "required": true, "tags": ["pii"], "regex": "^[^@]+@[^@]+$" }
        ]
    })
    .to_string();
    let events_contract = json!({
        "name": "analytics.events",
        "version": "1.0",
        "columns": [
            { "name": "event_id", "type": "int64", "required": true }
        ]
    })
    .to_string();

    let mut contracts = HashMap::new();
    contracts.insert(table_location.to_string(), orders_contract);
    contracts.insert(soft_location.to_string(), events_contract);
    let governance_manager = Arc::new(GovernanceManager::new(Arc::new(StaticContractProvider(
        contracts,
    ))));

    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(EchoKms),
    ));
    let uploaded = Arc::new(Mutex::new(HashMap::new()));
    let uploader = Arc::new(MemoryUploader {
        uploaded: uploaded.clone(),
    });
    let audit_buffer = Arc::new(AuditRingBuffer::new(32));

    let orchestrator = WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager.clone(),
        uploader,
        governance_manager,
        policy_manager,
    );

    let schema = Arc::new(Schema::new(vec![
        Field::new("order_id", DataType::Int64, false),
        Field::new("customer_email", DataType::Utf8, false),
    ]));
    let mut field_id_map = HashMap::new();
    field_id_map.insert("order_id".to_string(), 10);
    field_id_map.insert("customer_email".to_string(), 20);

    let write_req = IcebergTableWriteRequest {
        table_identifier: "analytics.orders".to_string(),
        table_location: table_location.to_string(),
        target_file_uri: target_file_uri.to_string(),
        field_id_map,
        key_material_format: KeyMaterialFormat::Pkmt1,
        master_key_id: Some("arn:aws:kms:us-east-1:123:key/orders".to_string()),
        vended_credentials: None,
    };

    // 1. Invalid email fails contract validation BEFORE any upload occurs
    let bad_batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["not-an-email"])),
        ],
    )
    .unwrap();
    let lint_err = orchestrator
        .write_table_data_file(&bad_batch, &write_req, Some("etl"), "producer_1", None)
        .await
        .unwrap_err();
    assert!(matches!(lint_err, WriteError::LintFailed(_)));
    assert!(uploaded.lock().unwrap().is_empty());

    // 2. Valid batch writes encrypted PKMT1 Parquet with field IDs & plaintext footer
    let good_batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int64Array::from(vec![101, 102])),
            Arc::new(StringArray::from(vec!["a@shop.com", "b@shop.com"])),
        ],
    )
    .unwrap();
    let written = orchestrator
        .write_table_data_file(&good_batch, &write_req, Some("etl"), "producer_1", None)
        .await
        .unwrap();

    assert_eq!(written.record_count, 2);
    assert_eq!(
        written.encrypted_columns,
        vec!["customer_email".to_string()]
    );

    let raw_bytes = Bytes::from(
        uploaded
            .lock()
            .unwrap()
            .get(target_file_uri)
            .expect("Uploaded file must exist")
            .clone(),
    );
    assert_eq!(written.file_size_in_bytes, raw_bytes.len() as u64);

    // Inspect plaintext footer without keys
    let meta = ParquetMetaDataReader::new()
        .parse_and_finish(&raw_bytes)
        .unwrap();
    let root_fields = meta
        .file_metadata()
        .schema_descr()
        .root_schema()
        .get_fields();
    assert_eq!(root_fields[0].get_basic_info().id(), 10);
    assert_eq!(root_fields[1].get_basic_info().id(), 20);

    let crypto_meta = meta.row_group(0).column(1).crypto_metadata().unwrap();
    let key_meta_bytes = match crypto_meta {
        ColumnCryptoMetaData::ENCRYPTION_WITH_COLUMN_KEY(col_meta) => {
            col_meta.key_metadata.as_ref().unwrap()
        }
        other => panic!("Unexpected crypto metadata variant: {:?}", other),
    };
    let parsed_km = parse_key_material(key_meta_bytes).unwrap();
    assert_eq!(parsed_km.format, KeyMaterialFormat::Pkmt1);
    assert_eq!(
        parsed_km.master_key_id.as_deref(),
        Some("arn:aws:kms:us-east-1:123:key/orders")
    );

    // Verify decryption round-trip
    let dec_props = crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        raw_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(dec_props),
    )
    .unwrap()
    .build()
    .unwrap();
    let read_batches: Vec<RecordBatch> = reader.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(read_batches[0].num_rows(), 2);

    // 3. Explicit soft migration writes unencrypted Parquet with field IDs
    let soft_schema = Arc::new(Schema::new(vec![Field::new(
        "event_id",
        DataType::Int64,
        false,
    )]));
    let soft_batch =
        RecordBatch::try_new(soft_schema, vec![Arc::new(Int64Array::from(vec![7]))]).unwrap();
    let mut soft_fids = HashMap::new();
    soft_fids.insert("event_id".to_string(), 1);
    let soft_req = IcebergTableWriteRequest {
        table_identifier: "analytics.events".to_string(),
        table_location: soft_location.to_string(),
        target_file_uri: "s3://lake/warehouse/analytics/events/data/part-00001.parquet".to_string(),
        field_id_map: soft_fids,
        key_material_format: KeyMaterialFormat::Pkmt1,
        master_key_id: None,
        vended_credentials: None,
    };
    let soft_written = orchestrator
        .write_table_data_file(&soft_batch, &soft_req, Some("etl"), "producer_1", None)
        .await
        .unwrap();
    assert!(soft_written.encrypted_columns.is_empty());
}
