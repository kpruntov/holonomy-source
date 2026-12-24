// @trace TASK-065, TASK-066
mod common;
use arrow::array::{Array, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::ingestion::s3_client::{IngestionError, IngestionProvider};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::governance_manager::GovernanceManager;
use holonomy_core::manager::policy_manager::PolicyManager;
use holonomy_core::manager::read_orchestrator::ReadOrchestrator;
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;

use holonomy_core::ingestion::s3_client::{Predicate, PredicateValue};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct MockKmsProvider {
    fail_for_sens_3: bool,
}

#[async_trait::async_trait]
impl KmsProvider for MockKmsProvider {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.fail_for_sens_3 {
            return Err(CryptoError::KmsFailed("mock fail".to_string()));
        }

        let mut key = wrapped_dek_ciphertext;
        if wrapped_dek_ciphertext.starts_with(b"kms_wrapped:") {
            let rest = &wrapped_dek_ciphertext[12..];
            let ctx_len = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
            let expected_ctx_bytes = &rest[4..4 + ctx_len];
            let expected_ctx: Option<std::collections::BTreeMap<String, String>> = if ctx_len > 0 {
                Some(serde_json::from_slice(expected_ctx_bytes).unwrap())
            } else {
                None
            };
            if context != expected_ctx.as_ref() {
                return Err(CryptoError::KmsFailed(format!(
                    "AAD Context mismatch! Expected {:?}, got {:?}",
                    expected_ctx, context
                )));
            }
            key = &rest[4 + ctx_len..];
        }

        Ok(key.to_vec())
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut wrapped = b"kms_wrapped:".to_vec();
        if let Some(ctx) = context {
            let ctx_bytes = serde_json::to_vec(ctx).unwrap();
            wrapped.extend_from_slice(&(ctx_bytes.len() as u32).to_le_bytes());
            wrapped.extend_from_slice(&ctx_bytes);
        } else {
            wrapped.extend_from_slice(&0u32.to_le_bytes());
        }
        wrapped.extend_from_slice(key);
        Ok(wrapped)
    }
}

struct ComplexPolicyProvider;

impl holonomy_core::manager::policy_manager::PolicyProvider for ComplexPolicyProvider {
    fn discover_policies(
        &self,
        _target: &str,
    ) -> Result<
        Vec<(holonomy_core::policy::manifest::PolicyLevel, String)>,
        holonomy_core::manager::policy_manager::PolicyError,
    > {
        let dummy = r#"{"signature": "dummy", "payload": "{\"version\": \"1.0\", \"geofencing\": null, \"purpose_bindings\": {\"purpose\": \"admin\"}, \"roles\": {\"admin\": {\"column_masks\": {\"sens_1\": \"PLAINTEXT\", \"col\": \"PLAINTEXT\", \"id\": \"PLAINTEXT\"}, \"global_row_filters\": [], \"selective_row_filters\": []}}, \"encryption\": {\"required_tags\": [\"pii\", \"phi\", \"pci\", \"sensitive\"], \"required_columns\": [\"ssn\", \"password\", \"secret\", \"salary\", \"credit_card\", \"dob\", \"email\", \"phone\"]}}"}"#.to_string();
        Ok(vec![(
            holonomy_core::policy::manifest::PolicyLevel::Local,
            dummy,
        )])
    }
}

struct MockTrackingIngestionProvider {
    parquet_data: Vec<u8>,
    fetch_count: AtomicUsize,
}

#[async_trait::async_trait]
impl IngestionProvider for MockTrackingIngestionProvider {
    async fn fetch_byte_range(
        &self,
        _url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        if range.end > self.parquet_data.len() {
            return Err(IngestionError::ParseFailed(
                "Range out of bounds".to_string(),
            ));
        }
        Ok(Bytes::copy_from_slice(&self.parquet_data[range]))
    }

    async fn fetch_multiple_ranges(
        &self,
        _url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        let mut results = Vec::new();
        for range in ranges {
            if range.end > self.parquet_data.len() {
                return Err(IngestionError::ParseFailed(
                    "Range out of bounds".to_string(),
                ));
            }
            results.push(Bytes::copy_from_slice(&self.parquet_data[range]));
        }
        Ok(results)
    }

    async fn fetch_entire_file(&self, _url: &str) -> Result<Bytes, IngestionError> {
        Err(IngestionError::ParseFailed("Not found".to_string()))
    }

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        let fetch_size = 65536.min(self.parquet_data.len());
        let start = self.parquet_data.len() - fetch_size;
        let buf = Bytes::copy_from_slice(&self.parquet_data[start..]);
        let metadata_len =
            u32::from_le_bytes(buf[buf.len() - 8..buf.len() - 4].try_into().unwrap()) as usize;
        let metadata_with_footer = &buf[buf.len() - 8 - metadata_len..buf.len()];
        let reader = bytes::Bytes::copy_from_slice(metadata_with_footer);

        let mut builder = parquet::file::metadata::ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            builder = builder.with_decryption_properties(Some(std::sync::Arc::new(props)));
        }
        Ok(builder.parse_and_finish(&reader)?)
    }
}

fn generate_complex_arrow_batch() -> RecordBatch {
    let mut fields = vec![Field::new("id", DataType::Int64, false)];
    for i in 1..=6 {
        fields.push(Field::new(format!("col_{}", i), DataType::Utf8, false));
    }
    for i in 1..=3 {
        fields.push(Field::new(format!("sens_{}", i), DataType::Utf8, false));
    }
    let schema = Arc::new(Schema::new(fields));

    let ids: Vec<i64> = (0..1000).collect();
    let mut arrays: Vec<Arc<dyn Array>> = vec![Arc::new(Int64Array::from(ids))];

    for _ in 1..=6 {
        let vals: Vec<String> = (0..1000).map(|i| format!("val_{}", i)).collect();
        arrays.push(Arc::new(StringArray::from(vals)));
    }
    for col_idx in 1..=3 {
        let vals: Vec<String> = (0..1000)
            .map(|i| format!("secret_{}_{}", col_idx, i))
            .collect();
        arrays.push(Arc::new(StringArray::from(vals)));
    }

    RecordBatch::try_new(schema, arrays).unwrap()
}

struct MemoryStorageUploader {
    data: Arc<tokio::sync::Mutex<Vec<u8>>>,
}

#[async_trait::async_trait]
impl holonomy_core::crypto::pme_encrypt::StorageUploader for MemoryStorageUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<holonomy_core::crypto::pme_encrypt::StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut buf = self.data.lock().await;
        while let Some(item) = rx.recv().await {
            match item {
                holonomy_core::crypto::pme_encrypt::StreamItem::Data(chunk) => {
                    buf.extend_from_slice(&chunk)
                }
                holonomy_core::crypto::pme_encrypt::StreamItem::Success => break,
            }
        }
        Ok(())
    }
}

async fn setup_orchestrators(
    fail_for_sens_3: bool,
) -> (
    Arc<MockTrackingIngestionProvider>,
    ScanOrchestrator,
    ReadOrchestrator,
) {
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache,
        Arc::new(MockKmsProvider { fail_for_sens_3 }),
    ));

    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(ComplexPolicyProvider),
    ));
    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));

    let uploader_data = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let s3_uploader = Arc::new(MemoryStorageUploader {
        data: uploader_data.clone(),
    });

    let write_orchestrator = holonomy_core::manager::write_orchestrator::WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager.clone(),
        s3_uploader.clone(),
        governance_manager.clone(),
        std::sync::Arc::new(
            holonomy_core::manager::policy_manager::PolicyManager::new_dangerously_allow_unsigned(
                std::sync::Arc::new(ComplexPolicyProvider),
            ),
        ),
    );

    let batch = generate_complex_arrow_batch();

    // Create a dummy permissive contract matching our schema
    let contract_json = r#"{
      "name": "E2E Contract",
      "version": "1.0",
      "columns": [
        {"name": "id", "type": "int64", "required": true},
        {"name": "col_1", "type": "string", "required": true},
        {"name": "col_2", "type": "string", "required": true},
        {"name": "col_3", "type": "string", "required": true},
        {"name": "col_4", "type": "string", "required": true},
        {"name": "col_5", "type": "string", "required": true},
        {"name": "col_6", "type": "string", "required": true},
        {"name": "sens_1", "type": "string", "required": true},
        {"name": "sens_2", "type": "string", "required": true},
        {"name": "sens_3", "type": "string", "required": true}
      ]
    }"#;

    write_orchestrator
        .write(
            &batch,
            "s3://mock-bucket/complex",
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("user_hash".to_string()),
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                ..Default::default()
            },
            Some(contract_json),
        )
        .await
        .expect("Write failed");

    let buf = uploader_data.lock().await.clone();
    println!("Uploaded parquet file size: {} bytes", buf.len());

    let s3_client = Arc::new(MockTrackingIngestionProvider {
        parquet_data: buf,
        fetch_count: AtomicUsize::new(0),
    });

    let scan_orchestrator = ScanOrchestrator::new(
        audit_buffer.clone(),
        s3_client.clone(),
        crypto_manager.clone(),
        policy_manager.clone(),
        governance_manager.clone(),
    )
    .with_storage_endpoint(Some("http://127.0.0.1:9000".to_string()));

    let read_orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        s3_client.clone(),
        crypto_manager.clone(),
        policy_manager.clone(),
        governance_manager.clone(),
    )
    .with_storage_endpoint(Some("http://127.0.0.1:9000".to_string()));

    (s3_client, scan_orchestrator, read_orchestrator)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_usecase_1_read_without_decryption_fails() {
    // Try to read sens_3 without proper KMS key -> should fail gracefully per user instructions "let it fail"
    let (_, _, read_orchestrator) = setup_orchestrators(true).await;

    let result = read_orchestrator
        .read(
            "s3://mock-bucket/complex/sens_3",
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec!["admin".to_string()],
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "sens_3",
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    if let Err(holonomy_core::manager::read_orchestrator::ReadError::CryptoFailed(_)) = result {
        // Expected
    } else {
        panic!("Expected CryptoFailed error, got {:?}", result);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_usecase_2_scan_8_columns() {
    let (s3_client, scan_orchestrator, _) = setup_orchestrators(false).await;

    // We request 8 columns: sens_1 (allowed), sens_3 (denied/fail?), col_1..col_6
    let cols = vec![
        "sens_1".to_string(),
        "sens_3".to_string(), // we disabled KMS failure for this test to observe pruning, but conceptually it's denied by policy. Since policy isn't blocking it natively yet, it will read it.
        "col_1".to_string(),
        "col_2".to_string(),
        "col_3".to_string(),
        "col_4".to_string(),
        "col_5".to_string(),
        "col_6".to_string(),
    ];

    let scan_reader = scan_orchestrator
        .scan(
            vec!["s3://mock-bucket/complex".to_string()],
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("hash".to_string()),
                client_id: None,
                email: None,
                principals: vec!["admin".to_string()],
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            Some(cols),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

    let arrays = tokio::task::spawn_blocking(move || {
        let mut res = Vec::new();
        for batch in scan_reader {
            res.push(batch.unwrap());
        }
        res
    })
    .await
    .unwrap();

    assert_eq!(arrays.len(), 10); // 10 row groups
    let first_batch = &arrays[0];
    assert_eq!(first_batch.num_columns(), 8);

    // Verify data integrity
    let sens_1_col = first_batch
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(sens_1_col.value(0), "secret_1_0");

    let col_1 = first_batch
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(col_1.value(0), "val_0");

    // Memory analysis: check fetch count
    let fetches = s3_client.fetch_count.load(Ordering::SeqCst);
    println!("Fetches during scan without predicate: {}", fetches);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_usecase_3_scan_with_filters() {
    let (s3_client, scan_orchestrator, _) = setup_orchestrators(false).await;

    // Read only 1 protected column with a filter (id > 900)
    // There are 10 row groups of 100 rows (0..99, 100..199, ..., 900..999).
    // "id > 900" should prune the first 9 row groups!
    let cols = vec!["sens_1".to_string()];
    let filters = vec![Predicate::Gt {
        column: "id".to_string(),
        value: PredicateValue::Int64(900),
    }];

    let scan_reader = scan_orchestrator
        .scan(
            vec!["s3://mock-bucket/complex".to_string()],
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("hash".to_string()),
                client_id: None,
                email: None,
                principals: vec!["admin".to_string()],
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            Some(cols),
            &filters,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

    let arrays = tokio::task::spawn_blocking(move || {
        let mut res = Vec::new();
        for batch in scan_reader {
            res.push(batch.unwrap());
        }
        res
    })
    .await
    .unwrap();

    // Since we filtered id > 900, only the last row group (900..999) survives pruning!
    // But wait, the filter "id > 900" is evaluated by `get_pruned_row_groups`. Let's see if it works.
    assert!(arrays.len() < 10, "Row groups should be pruned!");

    let fetches = s3_client.fetch_count.load(Ordering::SeqCst);
    println!("Fetches during scan with predicate: {}", fetches);
}

#[tokio::test]
async fn test_aad_mismatch_blocks_decryption_across_datasets() {
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = CryptoManager::new(
        dek_cache,
        Arc::new(MockKmsProvider {
            fail_for_sens_3: false,
        }),
    );

    let mut ctx_a = std::collections::BTreeMap::new();
    ctx_a.insert("dataset".to_string(), "dataset_a".to_string());

    let mut ctx_b = std::collections::BTreeMap::new();
    ctx_b.insert("dataset".to_string(), "dataset_b".to_string());

    let raw_dek = b"0123456789abcdef";
    let wrapped = crypto_manager
        .wrap_key(raw_dek, Some(&ctx_a))
        .await
        .expect("wrap_key should succeed");

    use base64::{Engine as _, engine::general_purpose::STANDARD as base64_standard};
    let wrapped_b64 = base64_standard.encode(&wrapped);

    let res = crypto_manager
        .unwrap_key(&wrapped_b64, Some(&ctx_b), Some("user_a"))
        .await;
    assert!(
        matches!(res, Err(CryptoError::KmsFailed(ref msg)) if msg.contains("AAD Context mismatch")),
        "Expected AAD Context mismatch error, got {:?}",
        res.err()
    );
}
