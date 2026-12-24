// @trace TASK-123
mod common;

use async_trait::async_trait;
use holonomy_core::audit::ring_buffer::AuditRingBuffer;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::ingestion::s3_client::IngestionProvider;
use holonomy_core::manager::crypto_manager::CryptoManager;
use holonomy_core::manager::governance_manager::GovernanceManager;
use holonomy_core::manager::policy_manager::PolicyManager;
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use std::sync::Arc;
use tokio::sync::Mutex;

struct MockS3WithSidecar {
    pub sidecar_fetched: Arc<Mutex<bool>>,
}

#[async_trait]
impl IngestionProvider for MockS3WithSidecar {
    async fn fetch_byte_range(
        &self,
        _target: &str,
        _range: std::ops::Range<usize>,
    ) -> Result<bytes::Bytes, holonomy_core::ingestion::s3_client::IngestionError> {
        Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("Not found".into()))
    }

    async fn fetch_multiple_ranges(
        &self,
        _target: &str,
        _ranges: Vec<std::ops::Range<usize>>,
    ) -> Result<Vec<bytes::Bytes>, holonomy_core::ingestion::s3_client::IngestionError> {
        Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("Not found".into()))
    }

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        _decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<
        parquet::file::metadata::ParquetMetaData,
        holonomy_core::ingestion::s3_client::IngestionError,
    > {
        Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("Not found".into()))
    }

    async fn fetch_entire_file(
        &self,
        target: &str,
    ) -> Result<bytes::Bytes, holonomy_core::ingestion::s3_client::IngestionError> {
        if target.ends_with("_holonomy_keys.json") {
            let mut fetched = self.sidecar_fetched.lock().await;
            *fetched = true;
            let json = r#"[
                {"purpose":"mock_purpose","column":"__footer__","wrapped_dek":"bW9jay13cmFwcGVkLWRlaw=="}
            ]"#;
            return Ok(bytes::Bytes::from(json));
        }
        Err(holonomy_core::ingestion::s3_client::IngestionError::ParseFailed("Not found".into()))
    }
}

#[tokio::test]
async fn test_sidecar_read() {
    let dek_cache = Arc::new(DekCache::new(std::time::Duration::from_secs(10)));
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache.clone(),
        Arc::new(common::MockKmsProvider),
    ));

    let fetched = Arc::new(Mutex::new(false));
    let provider = Arc::new(MockS3WithSidecar {
        sidecar_fetched: fetched.clone(),
    });

    let orchestrator = ScanOrchestrator::new(
        Arc::new(AuditRingBuffer::new(10)),
        provider,
        crypto_manager,
        Arc::new(PolicyManager::new_dangerously_allow_unsigned(Arc::new(
            common::MockPolicyProvider,
        ))),
        Arc::new(GovernanceManager::new(Arc::new(
            common::MockSchemaRegistryProvider,
        ))),
    );

    let user_ctx = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("user1".into()),
        client_id: None,
        email: None,
        principals: vec!["role1".into()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: std::collections::HashMap::new(),
        ..Default::default()
    };

    // We expect this to fail eventually because the Parquet file doesn't actually exist in our mock,
    // but it should first fetch the sidecar and try to parse it.
    let _ = orchestrator
        .scan(
            vec!["s3://bucket/partition/file.parquet".to_string()],
            Some("mock_purpose"),
            &user_ctx,
            None,
            &[],
            None,
            None,
            None,
            None,
        )
        .await;

    let was_fetched = *fetched.lock().await;
    assert!(was_fetched, "Should have fetched sidecar json");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_sidecar_warming_hits_dek_cache_without_extra_kms_calls() {
    use arrow::array::Int32Array;
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;
    use async_trait::async_trait;
    use base64::Engine;
    use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
    use holonomy_core::ingestion::s3_client::IngestionError;
    use holonomy_core::manager::crypto_manager::{CryptoError, KmsProvider};
    use holonomy_core::manager::policy_manager::{PolicyError, PolicyProvider};
    use holonomy_core::policy::manifest::{
        PolicyEnvelope, PolicyLevel, PolicyManifest, PrincipalPolicy,
    };
    use parquet::arrow::ArrowWriter;
    use parquet::file::metadata::ParquetMetaDataReader;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    struct CountingKms {
        decrypt_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl KmsProvider for CountingKms {
        async fn wrap_key(
            &self,
            dek: &[u8],
            _context: Option<&BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(dek.to_vec())
        }

        async fn decrypt_dek(
            &self,
            wrapped_dek: &[u8],
            _context: Option<&BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
            Ok(wrapped_dek.to_vec())
        }
    }

    struct PlaintextRolePolicyProvider;
    impl PolicyProvider for PlaintextRolePolicyProvider {
        fn discover_policies(
            &self,
            _target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            let mut column_masks = HashMap::new();
            column_masks.insert("id".to_string(), "PLAINTEXT".to_string());
            let mut principals = HashMap::new();
            principals.insert(
                "role1".to_string(),
                PrincipalPolicy {
                    global_row_filters: vec![],
                    selective_row_filters: vec![],
                    column_masks,
                    tag_masks: HashMap::new(),
                    sampling_cap: None,
                },
            );
            let manifest = PolicyManifest {
                version: "1.0".to_string(),
                expires_at: None,
                principals,
                encryption: None,
                purpose_bindings: None,
                ..Default::default()
            };
            let env = PolicyEnvelope {
                signature: "unsigned".to_string(),
                payload: serde_json::to_string(&manifest).unwrap(),
            };
            Ok(vec![(
                PolicyLevel::Global,
                serde_json::to_string(&env).unwrap(),
            )])
        }
    }

    let raw_key = vec![7u8; 16];
    let mut column_deks = HashMap::new();
    column_deks.insert("id".to_string(), Zeroizing::new(raw_key.clone()));
    let mut wrapped_column_deks = HashMap::new();
    wrapped_column_deks.insert("id".to_string(), raw_key.clone());

    let encryptor = PmeEncryptor::new(
        "dataset".to_string(),
        Zeroizing::new(raw_key.clone()),
        raw_key.clone(),
        column_deks,
        wrapped_column_deks,
    );
    let props = encryptor.get_writer_properties_builder().build();

    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int32, false)]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int32Array::from(vec![10, 20]))],
    )
    .unwrap();

    let mut parquet_buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_buf, schema, Some(props)).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }
    let parquet_bytes = bytes::Bytes::from(parquet_buf);

    let sidecar_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_key);
    let sidecar_json = format!(
        r#"[{{"purpose":"mock_purpose","column":"__footer__","wrapped_dek":"{k}","aad":{{"tool":"holonomy","dataset":"dataset","column":"__footer__"}}}},{{"purpose":"mock_purpose","column":"id","wrapped_dek":"{k}","aad":{{"tool":"holonomy","dataset":"dataset","column":"id"}}}}]"#,
        k = sidecar_b64
    );

    struct SidecarMockIngestion {
        parquet_bytes: bytes::Bytes,
        sidecar_json: String,
        sidecar_fetched: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl IngestionProvider for SidecarMockIngestion {
        async fn fetch_byte_range(
            &self,
            _target: &str,
            range: std::ops::Range<usize>,
        ) -> Result<bytes::Bytes, IngestionError> {
            Ok(self.parquet_bytes.slice(range))
        }

        async fn fetch_multiple_ranges(
            &self,
            _target: &str,
            ranges: Vec<std::ops::Range<usize>>,
        ) -> Result<Vec<bytes::Bytes>, IngestionError> {
            Ok(ranges
                .into_iter()
                .map(|r| self.parquet_bytes.slice(r))
                .collect())
        }

        async fn fetch_parquet_metadata(
            &self,
            _url: &str,
            decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
        ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
            let mut reader = ParquetMetaDataReader::new();
            if let Some(props) = decryption_props {
                reader = reader.with_decryption_properties(Some(std::sync::Arc::new(props)));
            }
            reader
                .parse_and_finish(&self.parquet_bytes)
                .map_err(|e| IngestionError::ParseFailed(e.to_string()))
        }

        async fn fetch_entire_file(&self, target: &str) -> Result<bytes::Bytes, IngestionError> {
            if target.ends_with("_holonomy_keys.json") {
                let mut fetched = self.sidecar_fetched.lock().await;
                *fetched = true;
                return Ok(bytes::Bytes::from(self.sidecar_json.clone()));
            }
            Err(IngestionError::ParseFailed("Not found".into()))
        }
    }

    let decrypt_calls = Arc::new(AtomicUsize::new(0));
    let dek_cache = Arc::new(DekCache::new(std::time::Duration::from_secs(60)));
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache,
        Arc::new(CountingKms {
            decrypt_calls: decrypt_calls.clone(),
        }),
    ));

    let fetched = Arc::new(Mutex::new(false));
    let provider = Arc::new(SidecarMockIngestion {
        parquet_bytes,
        sidecar_json,
        sidecar_fetched: fetched.clone(),
    });
    let audit_buffer = Arc::new(AuditRingBuffer::new(10));

    let orchestrator = ScanOrchestrator::new(
        audit_buffer.clone(),
        provider,
        crypto_manager,
        Arc::new(PolicyManager::new_dangerously_allow_unsigned(Arc::new(
            PlaintextRolePolicyProvider,
        ))),
        Arc::new(GovernanceManager::new(Arc::new(
            common::MockSchemaRegistryProvider,
        ))),
    );

    let user_ctx = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("user1".into()),
        client_id: None,
        email: None,
        principals: vec!["role1".into()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: std::collections::HashMap::new(),
        ..Default::default()
    };

    let reader = orchestrator
        .scan(
            vec![
                "s3://bucket/partition/part-0.parquet".to_string(),
                "s3://bucket/partition/part-1.parquet".to_string(),
            ],
            Some("mock_purpose"),
            &user_ctx,
            Some(vec!["id".to_string()]),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .expect("Multi-target PME scan should succeed");

    let total_rows = tokio::task::spawn_blocking(move || {
        let mut rows = 0usize;
        for batch_res in reader {
            let batch = batch_res.expect("Batch read should succeed");
            rows += batch.num_rows();
        }
        rows
    })
    .await
    .expect("spawn_blocking should succeed");

    assert_eq!(total_rows, 4);
    assert!(*fetched.lock().await, "Sidecar should be fetched");
    assert_eq!(
        decrypt_calls.load(Ordering::SeqCst),
        2,
        "KMS decrypt_dek should be called exactly twice (footer + id) during sidecar warming and cached for all PME files"
    );

    let event = audit_buffer.pop().expect("Audit event should be emitted");
    assert!(
        event.file_signature.contains("(+1 targets; sha256:"),
        "Expected compact multi-target audit signature, got: {}",
        event.file_signature
    );
}

#[tokio::test]
async fn test_multi_target_scan_rejects_heterogeneous_policy_boundary() {
    use holonomy_core::manager::policy_manager::{PolicyError, PolicyProvider};
    use holonomy_core::policy::manifest::{
        PolicyEnvelope, PolicyLevel, PolicyManifest, PrincipalPolicy,
    };
    use std::collections::HashMap;

    struct HeterogeneousPolicyProvider;
    impl PolicyProvider for HeterogeneousPolicyProvider {
        fn discover_policies(
            &self,
            target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            let mut column_masks = HashMap::new();
            if target.contains("/hr/") {
                column_masks.insert("salary".to_string(), "REDACT".to_string());
            } else {
                column_masks.insert("salary".to_string(), "HASH".to_string());
            }
            let mut principals = HashMap::new();
            principals.insert(
                "analyst".to_string(),
                PrincipalPolicy {
                    global_row_filters: vec![],
                    selective_row_filters: vec![],
                    column_masks,
                    tag_masks: HashMap::new(),
                    sampling_cap: None,
                },
            );
            let manifest = PolicyManifest {
                version: "1.0".to_string(),
                expires_at: None,
                principals,
                encryption: None,
                purpose_bindings: None,
                ..Default::default()
            };
            let env = PolicyEnvelope {
                signature: "unsigned".to_string(),
                payload: serde_json::to_string(&manifest).unwrap(),
            };
            Ok(vec![(
                PolicyLevel::Global,
                serde_json::to_string(&env).unwrap(),
            )])
        }
    }

    let orchestrator = ScanOrchestrator::new(
        Arc::new(AuditRingBuffer::new(10)),
        Arc::new(MockS3WithSidecar {
            sidecar_fetched: Arc::new(Mutex::new(false)),
        }),
        Arc::new(CryptoManager::new(
            Arc::new(DekCache::new(std::time::Duration::from_secs(10))),
            Arc::new(common::MockKmsProvider),
        )),
        Arc::new(PolicyManager::new_dangerously_allow_unsigned(Arc::new(
            HeterogeneousPolicyProvider,
        ))),
        Arc::new(GovernanceManager::new(Arc::new(
            common::MockSchemaRegistryProvider,
        ))),
    );

    let user_ctx = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("user1".into()),
        client_id: None,
        email: None,
        principals: vec!["analyst".into()],
        extra: HashMap::new(),
        ..Default::default()
    };

    let res = orchestrator
        .scan(
            vec![
                "s3://bucket/finance/a.parquet".to_string(),
                "s3://bucket/hr/b.parquet".to_string(),
            ],
            Some("analytics"),
            &user_ctx,
            None,
            &[],
            None,
            None,
            None,
            None,
        )
        .await;

    match res {
        Err(err_msg) => assert!(
            err_msg.contains("Heterogeneous policy boundary violation"),
            "Unexpected error message: {}",
            err_msg
        ),
        Ok(_) => panic!("Expected Heterogeneous policy boundary violation error"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_scan_masks_non_nullable_numeric_column_without_arrow_error() {
    use arrow::array::Int32Array;
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;
    use async_trait::async_trait;
    use base64::Engine;
    use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
    use holonomy_core::ingestion::s3_client::IngestionError;
    use holonomy_core::manager::crypto_manager::{CryptoError, KmsProvider};
    use holonomy_core::manager::policy_manager::{PolicyError, PolicyProvider};
    use holonomy_core::policy::manifest::{
        PolicyEnvelope, PolicyLevel, PolicyManifest, PrincipalPolicy,
    };
    use parquet::arrow::ArrowWriter;
    use parquet::file::metadata::ParquetMetaDataReader;
    use std::collections::{BTreeMap, HashMap};
    use zeroize::Zeroizing;

    struct StaticKms;
    #[async_trait]
    impl KmsProvider for StaticKms {
        async fn wrap_key(
            &self,
            dek: &[u8],
            _context: Option<&BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(dek.to_vec())
        }

        async fn decrypt_dek(
            &self,
            wrapped_dek: &[u8],
            _context: Option<&BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(wrapped_dek.to_vec())
        }
    }

    struct RedactSalaryPolicyProvider;
    impl PolicyProvider for RedactSalaryPolicyProvider {
        fn discover_policies(
            &self,
            _target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            let mut column_masks = HashMap::new();
            column_masks.insert("salary".to_string(), "REDACT".to_string());
            let mut principals = HashMap::new();
            principals.insert(
                "role1".to_string(),
                PrincipalPolicy {
                    global_row_filters: vec![],
                    selective_row_filters: vec![],
                    column_masks,
                    tag_masks: HashMap::new(),
                    sampling_cap: None,
                },
            );
            let manifest = PolicyManifest {
                version: "1.0".to_string(),
                expires_at: None,
                principals,
                encryption: None,
                purpose_bindings: None,
                ..Default::default()
            };
            let env = PolicyEnvelope {
                signature: "unsigned".to_string(),
                payload: serde_json::to_string(&manifest).unwrap(),
            };
            Ok(vec![(
                PolicyLevel::Global,
                serde_json::to_string(&env).unwrap(),
            )])
        }
    }

    let raw_key = vec![9u8; 16];
    let mut column_deks = HashMap::new();
    column_deks.insert("salary".to_string(), Zeroizing::new(raw_key.clone()));
    let mut wrapped_column_deks = HashMap::new();
    wrapped_column_deks.insert("salary".to_string(), raw_key.clone());

    let encryptor = PmeEncryptor::new(
        "users".to_string(),
        Zeroizing::new(raw_key.clone()),
        raw_key.clone(),
        column_deks,
        wrapped_column_deks,
    );
    let props = encryptor.get_writer_properties_builder().build();

    let schema = Arc::new(Schema::new(vec![Field::new(
        "salary",
        DataType::Int32,
        false,
    )]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int32Array::from(vec![90000, 110000]))],
    )
    .unwrap();

    let mut parquet_buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_buf, schema, Some(props)).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }
    let parquet_bytes = bytes::Bytes::from(parquet_buf);

    let sidecar_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_key);
    let sidecar_json = format!(
        r#"[{{"purpose":"analytics","column":"salary","wrapped_dek":"{}"}}]"#,
        sidecar_b64
    );

    struct SingleFileIngestion {
        parquet_bytes: bytes::Bytes,
        sidecar_json: String,
    }

    #[async_trait]
    impl IngestionProvider for SingleFileIngestion {
        async fn fetch_byte_range(
            &self,
            _target: &str,
            range: std::ops::Range<usize>,
        ) -> Result<bytes::Bytes, IngestionError> {
            Ok(self.parquet_bytes.slice(range))
        }

        async fn fetch_multiple_ranges(
            &self,
            _target: &str,
            ranges: Vec<std::ops::Range<usize>>,
        ) -> Result<Vec<bytes::Bytes>, IngestionError> {
            Ok(ranges
                .into_iter()
                .map(|r| self.parquet_bytes.slice(r))
                .collect())
        }

        async fn fetch_parquet_metadata(
            &self,
            _url: &str,
            decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
        ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
            let mut reader = ParquetMetaDataReader::new();
            if let Some(props) = decryption_props {
                reader = reader.with_decryption_properties(Some(std::sync::Arc::new(props)));
            }
            reader
                .parse_and_finish(&self.parquet_bytes)
                .map_err(|e| IngestionError::ParseFailed(e.to_string()))
        }

        async fn fetch_entire_file(&self, target: &str) -> Result<bytes::Bytes, IngestionError> {
            if target.ends_with("_holonomy_keys.json") {
                return Ok(bytes::Bytes::from(self.sidecar_json.clone()));
            }
            Err(IngestionError::ParseFailed("Not found".into()))
        }
    }

    let orchestrator = ScanOrchestrator::new(
        Arc::new(AuditRingBuffer::new(10)),
        Arc::new(SingleFileIngestion {
            parquet_bytes,
            sidecar_json,
        }),
        Arc::new(CryptoManager::new(
            Arc::new(DekCache::new(std::time::Duration::from_secs(60))),
            Arc::new(StaticKms),
        )),
        Arc::new(PolicyManager::new_dangerously_allow_unsigned(Arc::new(
            RedactSalaryPolicyProvider,
        ))),
        Arc::new(GovernanceManager::new(Arc::new(
            common::MockSchemaRegistryProvider,
        ))),
    );

    let user_ctx = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("user1".into()),
        client_id: None,
        email: None,
        principals: vec!["role1".into()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: HashMap::new(),
        ..Default::default()
    };

    let reader = orchestrator
        .scan(
            vec!["s3://bucket/non_nullable_salary.parquet".to_string()],
            Some("analytics"),
            &user_ctx,
            Some(vec!["salary".to_string()]),
            &[],
            None,
            None,
            None,
            None,
        )
        .await
        .expect("Scan should succeed on redacted non-nullable numeric column");

    let batches = tokio::task::spawn_blocking(move || {
        reader
            .collect::<Result<Vec<_>, _>>()
            .expect("Batch stream must not fail with ArrowInvalid nullability error")
    })
    .await
    .unwrap();

    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows, 2);
    for b in batches {
        for i in 0..b.num_rows() {
            assert!(
                b.column(0).is_null(i),
                "Redacted numeric column must be null"
            );
        }
    }
}
