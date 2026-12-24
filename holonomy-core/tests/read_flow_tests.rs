// @trace TASK-114
// @trace TASK-065, TASK-066
mod common;
use common::MockPolicyProvider;
// @trace TASK-013
// @trace TASK-042

use bytes::Bytes;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::ingestion::s3_client::{IngestionError, IngestionProvider};
use holonomy_core::manager::crypto_manager::CryptoManager;
use holonomy_core::manager::governance_manager::GovernanceManager;
use holonomy_core::manager::policy_manager::PolicyManager;
use holonomy_core::manager::read_orchestrator::{ReadError, ReadOrchestrator};
use std::fs;
use std::ops::Range;
use std::sync::Arc;

struct MockKmsProvider;

#[async_trait::async_trait]
impl holonomy_core::manager::crypto_manager::KmsProvider for MockKmsProvider {
    async fn decrypt_dek(
        &self,
        _wrapped_dek_ciphertext: &[u8],
        _context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, holonomy_core::manager::crypto_manager::CryptoError> {
        Ok(b"1234567890123456".to_vec())
    }

    async fn wrap_key(
        &self,
        _key: &[u8],
        _context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, holonomy_core::manager::crypto_manager::CryptoError> {
        Ok(b"kms_wrapped_mock".to_vec())
    }
}

struct MockIngestionProvider {
    parquet_data: Vec<u8>,
}

#[async_trait::async_trait]
impl IngestionProvider for MockIngestionProvider {
    async fn fetch_byte_range(
        &self,
        _url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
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

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        let len = self.parquet_data.len();
        if len < 8 {
            return Err(IngestionError::InvalidFooter);
        }
        let metadata_len =
            u32::from_le_bytes(self.parquet_data[len - 8..len - 4].try_into().unwrap()) as usize;
        let metadata_with_footer = &self.parquet_data[len - 8 - metadata_len..len];
        let reader = Bytes::copy_from_slice(metadata_with_footer);
        let mut builder = parquet::file::metadata::ParquetMetaDataReader::new();
        if let Some(props) = decryption_props {
            builder = builder.with_decryption_properties(Some(Arc::new(props)));
        }
        Ok(builder.parse_and_finish(&reader)?)
    }

    async fn fetch_entire_file(&self, _url: &str) -> Result<Bytes, IngestionError> {
        Err(IngestionError::ParseFailed("Not found".to_string()))
    }
}

#[tokio::test]
async fn test_read_rejects_missing_purpose_none() {
    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache,
        Arc::new(common::MockKmsProvider),
    ));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(MockPolicyProvider),
    ));
    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        Arc::new(MockIngestionProvider {
            parquet_data: vec![],
        }),
        crypto_manager,
        policy_manager,
        governance_manager,
    );

    let result = orchestrator
        .read(
            "http://dummy",
            None,
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec![],
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "id",
            None,
            None,
            None,
        )
        .await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), ReadError::MissingPurpose));
}

#[tokio::test]
async fn test_read_rejects_empty_purpose_string() {
    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache,
        Arc::new(common::MockKmsProvider),
    ));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(MockPolicyProvider),
    ));
    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        Arc::new(MockIngestionProvider {
            parquet_data: vec![],
        }),
        crypto_manager,
        policy_manager,
        governance_manager,
    );

    let result = orchestrator
        .read(
            "http://dummy",
            Some(""),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec![],
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "id",
            None,
            None,
            None,
        )
        .await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), ReadError::MissingPurpose));
}

#[tokio::test]
async fn test_end_to_end_read_flow_with_parquet() {
    let parquet_data = fs::read("tests/sample.parquet").expect("Failed to read sample.parquet");

    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let s3_client = Arc::new(MockIngestionProvider { parquet_data });
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(
        dek_cache,
        Arc::new(common::MockKmsProvider),
    ));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(MockPolicyProvider),
    ));
    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        s3_client,
        crypto_manager,
        policy_manager,
        governance_manager,
    );

    let result = orchestrator
        .read(
            "mock://sample.parquet",
            Some("business-analysis"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec![],
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "id",
            None,
            None,
            None,
        )
        .await;
    assert!(result.is_ok(), "End-to-end read failed: {:?}", result.err());

    let array = result.unwrap();
    // In our CryptoManager, we convert the fetched chunks into a BinaryArray
    assert!(
        !array.is_empty(),
        "Should have returned actual Arrow pointers derived from chunks"
    );

    // Wait for the async channel message without sleeping!
    let event = audit_buffer.pop().expect("Audit event was not fired");
    assert_eq!(event.business_purpose, "business-analysis");
    assert_eq!(event.file_signature, "mock://sample.parquet");
}

struct MockIngestionProviderKmsFailure;

#[async_trait::async_trait]
impl IngestionProvider for MockIngestionProviderKmsFailure {
    async fn fetch_byte_range(
        &self,
        _url: &str,
        _range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        Err(IngestionError::Parquet(
            parquet::errors::ParquetError::General("KMS Failed: KmsFailed".to_string()),
        ))
    }

    async fn fetch_multiple_ranges(
        &self,
        _url: &str,
        _ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        Err(IngestionError::Parquet(
            parquet::errors::ParquetError::General("KMS Failed: KmsFailed".to_string()),
        ))
    }

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        _decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        Err(IngestionError::Parquet(
            parquet::errors::ParquetError::General("KMS Failed: KmsFailed".to_string()),
        ))
    }

    async fn fetch_entire_file(&self, _url: &str) -> Result<Bytes, IngestionError> {
        Err(IngestionError::ParseFailed("Not found".to_string()))
    }
}

#[tokio::test]
async fn test_read_rejects_kms_failure() {
    let _parquet_data = fs::read("tests/sample.parquet").expect("Failed to read sample.parquet");

    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let s3_client = Arc::new(MockIngestionProviderKmsFailure);
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(dek_cache, Arc::new(MockKmsProvider)));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(MockPolicyProvider),
    ));
    let governance_manager = Arc::new(GovernanceManager::new(Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        s3_client,
        crypto_manager,
        policy_manager,
        governance_manager,
    );

    let result = orchestrator
        .read(
            "mock://sample.parquet",
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec![],
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "id",
            None,
            None,
            None,
        )
        .await;
    assert!(result.is_err());

    // Ensure audit event was fired on failed read
    let event = audit_buffer.pop().expect("Audit event was not fired");
    assert_eq!(
        event.action,
        holonomy_core::audit::ring_buffer::Action::Read
    );
}

// @trace TASK-036
#[tokio::test]
async fn test_read_succeeds_with_audit_event() {
    let parquet_data = fs::read("tests/sample.parquet").expect("Failed to read sample.parquet");

    let audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let s3_client = Arc::new(MockIngestionProvider { parquet_data });
    let dek_cache = Arc::new(DekCache::default());
    let crypto_manager = Arc::new(CryptoManager::new(dek_cache, Arc::new(MockKmsProvider)));
    let policy_manager = Arc::new(PolicyManager::new_dangerously_allow_unsigned(
        std::sync::Arc::new(MockPolicyProvider),
    ));

    let governance_manager = Arc::new(GovernanceManager::new(Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = ReadOrchestrator::new(
        audit_buffer.clone(),
        s3_client,
        crypto_manager,
        policy_manager,
        governance_manager,
    );

    let result = orchestrator
        .read(
            "mock://sample.parquet",
            Some("purpose"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                client_id: None,
                email: None,
                principals: vec![],
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
                extra: std::collections::HashMap::new(),
                ..Default::default()
            },
            "id",
            None,
            None,
            None,
        )
        .await;
    assert!(result.is_ok());

    // Ensure audit event was fired on successful read
    let event = audit_buffer.pop().expect("Audit event was not fired");
    assert_eq!(
        event.action,
        holonomy_core::audit::ring_buffer::Action::Read
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_end_to_end_signed_policy_and_pme_encrypted_read() {
    use arrow::array::{Array, Int32Array, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;
    use ed25519_dalek::SigningKey;
    use holonomy_core::auth::jwt_validator::UserContext;
    use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
    use holonomy_core::manager::policy_manager::{PolicyError, PolicyProvider};
    use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
    use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
    use holonomy_core::policy::signer::sign_manifest;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    struct SignedPolicyProvider {
        envelope_json: String,
    }

    impl PolicyProvider for SignedPolicyProvider {
        fn discover_policies(
            &self,
            _target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            Ok(vec![(PolicyLevel::Global, self.envelope_json.clone())])
        }
    }

    struct PassthroughKms;

    #[async_trait::async_trait]
    impl holonomy_core::manager::crypto_manager::KmsProvider for PassthroughKms {
        async fn decrypt_dek(
            &self,
            wrapped_dek_ciphertext: &[u8],
            _context: Option<&std::collections::BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, holonomy_core::manager::crypto_manager::CryptoError> {
            Ok(wrapped_dek_ciphertext.to_vec())
        }

        async fn wrap_key(
            &self,
            key: &[u8],
            _context: Option<&std::collections::BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, holonomy_core::manager::crypto_manager::CryptoError> {
            Ok(key.to_vec())
        }
    }

    struct CaptureUploader {
        data: Arc<tokio::sync::Mutex<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl StorageUploader for CaptureUploader {
        async fn upload_stream(
            &self,
            _key: &str,
            mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut buf = self.data.lock().await;
            while let Some(item) = rx.recv().await {
                match item {
                    StreamItem::Data(chunk) => buf.extend_from_slice(&chunk),
                    StreamItem::Success => break,
                }
            }
            Ok(())
        }
    }

    let secret = [7u8; 32];
    let signing_key = SigningKey::from_bytes(&secret);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let manifest_payload = serde_json::json!({
        "version": "1.0",
        "purpose_bindings": {
            "analytics": "analyst"
        },
        "encryption": {
            "required_tags": ["pii"],
            "required_columns": []
        },
        "principals": {
            "analyst": {
                "column_masks": {
                    "id": "PLAINTEXT"
                },
                "tag_masks": {
                    "pii": "REDACT"
                },
                "global_row_filters": [],
                "selective_row_filters": []
            }
        }
    })
    .to_string();

    let sig = sign_manifest(&manifest_payload, &secret).unwrap();
    let envelope_json = serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: manifest_payload,
    })
    .unwrap();

    let policy_provider = Arc::new(SignedPolicyProvider { envelope_json });
    let policy_manager = Arc::new(PolicyManager::with_public_key(
        policy_provider.clone(),
        verifying_key,
    ));
    let governance_manager = Arc::new(GovernanceManager::new(Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let write_audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let write_crypto = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(PassthroughKms),
    ));
    let captured_bytes = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let uploader = Arc::new(CaptureUploader {
        data: captured_bytes.clone(),
    });

    let write_orchestrator = WriteOrchestrator::new(
        write_audit_buffer,
        write_crypto,
        uploader,
        governance_manager.clone(),
        policy_manager.clone(),
    );

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int32Array::from(vec![10, 20])),
            Arc::new(StringArray::from(vec![
                "alice@example.com",
                "bob@example.com",
            ])),
        ],
    )
    .unwrap();

    let contract_json = r#"{
        "name": "e2e_signed_read_contract",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "email", "type": "string", "required": true, "tags": ["pii"]}
        ]
    }"#;

    write_orchestrator
        .write(
            &batch,
            "mock://e2e_signed.parquet",
            Some("etl_ingest"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("producer_1".to_string()),
                trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::VerifiedIdp,
                ..Default::default()
            },
            Some(contract_json),
        )
        .await
        .expect("Encrypted PME write failed");

    let parquet_bytes = captured_bytes.lock().await.clone();

    // Verify encrypted column cannot be read without decryption keys
    let mut raw_reader =
        ParquetRecordBatchReaderBuilder::try_new(Bytes::from(parquet_bytes.clone()))
            .expect("Plaintext footer should parse")
            .build()
            .expect("Raw reader build should succeed");
    let raw_batch_res = raw_reader.next().expect("Expected first batch result");
    assert!(
        raw_batch_res.is_err(),
        "Raw Parquet reader without DEK must fail to read encrypted email column"
    );

    let user_ctx = UserContext {
        sub: Some("analyst_1".to_string()),
        client_id: None,
        email: None,
        principals: vec!["analyst".to_string()],
        trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
        extra: std::collections::HashMap::new(),
        ..Default::default()
    };

    // 1. Wrong public key must fail signature verification before reading
    let wrong_policy_manager = Arc::new(PolicyManager::with_public_key(
        policy_provider.clone(),
        [9u8; 32],
    ));
    let wrong_key_orchestrator = ReadOrchestrator::new(
        Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10)),
        Arc::new(MockIngestionProvider {
            parquet_data: parquet_bytes.clone(),
        }),
        Arc::new(CryptoManager::new(
            Arc::new(DekCache::default()),
            Arc::new(PassthroughKms),
        )),
        wrong_policy_manager,
        governance_manager.clone(),
    );
    let wrong_res = wrong_key_orchestrator
        .read(
            "mock://e2e_signed.parquet",
            Some("analytics"),
            &user_ctx,
            "email",
            None,
            None,
            None,
        )
        .await;
    assert!(
        matches!(
            wrong_res,
            Err(ReadError::PolicyFailed(
                holonomy_core::manager::policy_manager::PolicyError::InvalidSignature
            ))
        ),
        "Expected InvalidSignature for mismatched public key, got {:?}",
        wrong_res
    );

    // 2. Valid public key verifies policy, decrypts PME column, masks pii tag, and emits audit event
    let read_audit_buffer = Arc::new(holonomy_core::audit::ring_buffer::AuditRingBuffer::new(10));
    let read_orchestrator = ReadOrchestrator::new(
        read_audit_buffer.clone(),
        Arc::new(MockIngestionProvider {
            parquet_data: parquet_bytes,
        }),
        Arc::new(CryptoManager::new(
            Arc::new(DekCache::default()),
            Arc::new(PassthroughKms),
        )),
        policy_manager,
        governance_manager,
    );

    let arr = read_orchestrator
        .read(
            "mock://e2e_signed.parquet",
            Some("analytics"),
            &user_ctx,
            "email",
            None,
            None,
            None,
        )
        .await
        .expect("Signed policy + PME encrypted read should succeed");

    let masked = arr.as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(masked.len(), 2);
    assert_eq!(masked.value(0), "***");
    assert_eq!(masked.value(1), "***");

    let event = read_audit_buffer.pop().expect("Expected audit event");
    assert_eq!(
        event.action,
        holonomy_core::audit::ring_buffer::Action::Read
    );
    assert_eq!(event.business_purpose, "analytics");
}
