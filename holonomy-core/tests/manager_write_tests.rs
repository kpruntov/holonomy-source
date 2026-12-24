// @trace TASK-017, TASK-066
// @trace TASK-042
mod common;

use arrow::array::{Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use holonomy_core::audit::ring_buffer::{Action, AuditRingBuffer};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::manager::crypto_manager::CryptoManager;
use holonomy_core::manager::governance_manager::GovernanceManager;
use holonomy_core::manager::write_orchestrator::{WriteError, WriteOrchestrator};
use std::sync::Arc;

struct MockStorageUploader;

#[async_trait::async_trait]
impl StorageUploader for MockStorageUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut success = false;
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(_) => {}
                StreamItem::Success => {
                    success = true;
                    break;
                }
            }
        }
        if success {
            Ok(())
        } else {
            Err("Upload aborted".into())
        }
    }
}

#[tokio::test]
async fn test_write_orchestrator_success() {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("name", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["Alice", "Bob"])),
        ],
    )
    .unwrap();

    let contract_json = r#"{
        "name": "test_contract",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int32", "required": true },
            { "name": "name", "type": "string", "required": true }
        ]
    }"#;
    let uploader = Arc::new(MockStorageUploader);

    let dek_cache = DekCache::new(std::time::Duration::from_secs(10));
    // Pre-seed the cache to mock the KMS response
    let dek_id = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"test.parquet");
        hex::encode(hasher.finalize())
    };
    dek_cache.insert(dek_id, b"1234567890123456".to_vec());
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(dek_cache),
        Arc::new(common::MockKmsProvider),
    ));
    let audit_buffer = Arc::new(AuditRingBuffer::new(10));

    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager,
        uploader,
        governance_manager,
        std::sync::Arc::new(
            holonomy_core::manager::policy_manager::PolicyManager::new_dangerously_allow_unsigned(
                std::sync::Arc::new(common::MockPolicyProvider),
            ),
        ),
    );

    let result = orchestrator
        .write(
            &batch,
            "test.parquet",
            Some("Testing write flow"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                ..Default::default()
            },
            Some(contract_json),
        )
        .await;

    assert!(result.is_ok());

    let audit_event = audit_buffer.pop().expect("Should receive audit event");
    assert_eq!(audit_event.action, Action::Write);
    assert_eq!(audit_event.business_purpose, "Testing write flow");
}

#[tokio::test]
async fn test_write_orchestrator_lint_failure() {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("name", DataType::Utf8, false),
    ]));
    // Invalid data according to a strict contract
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["Alice", "Bob"])),
        ],
    )
    .unwrap();

    // Contract expects a third column "extra" which is required
    let contract_json = r#"{
        "name": "test_contract",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int32", "required": true },
            { "name": "name", "type": "string", "required": true },
            { "name": "extra", "type": "string", "required": true }
        ]
    }"#;

    let uploader = Arc::new(MockStorageUploader);
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::new(std::time::Duration::from_secs(10))),
        Arc::new(common::MockKmsProvider),
    ));
    let audit_buffer = Arc::new(AuditRingBuffer::new(10));

    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager,
        uploader,
        governance_manager,
        std::sync::Arc::new(
            holonomy_core::manager::policy_manager::PolicyManager::new_dangerously_allow_unsigned(
                std::sync::Arc::new(common::MockPolicyProvider),
            ),
        ),
    );

    let result = orchestrator
        .write(
            &batch,
            "test.parquet",
            Some("Testing lint failure"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("mock_user_hash".to_string()),
                ..Default::default()
            },
            Some(contract_json),
        )
        .await;

    match result {
        Err(WriteError::LintFailed(errs)) => {
            assert!(!errs.is_empty(), "Expected lint errors");
        }
        _ => panic!("Expected LintFailed error"),
    }
}

#[tokio::test]
async fn test_write_orchestrator_missing_purpose() {
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int32, false)]));
    let batch =
        RecordBatch::try_new(schema.clone(), vec![Arc::new(Int32Array::from(vec![1]))]).unwrap();

    let contract_json = r#"{
        "name": "test_contract",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int32", "required": true }
        ]
    }"#;
    let uploader = Arc::new(MockStorageUploader);
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::new(std::time::Duration::from_secs(10))),
        Arc::new(common::MockKmsProvider),
    ));
    let audit_buffer = Arc::new(AuditRingBuffer::new(10));

    let governance_manager = Arc::new(GovernanceManager::new(std::sync::Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let orchestrator = WriteOrchestrator::new(
        audit_buffer.clone(),
        crypto_manager,
        uploader,
        governance_manager,
        std::sync::Arc::new(
            holonomy_core::manager::policy_manager::PolicyManager::new_dangerously_allow_unsigned(
                std::sync::Arc::new(common::MockPolicyProvider),
            ),
        ),
    );

    // Test with None
    let mock_user = holonomy_core::auth::jwt_validator::UserContext {
        sub: Some("mock_user_hash".to_string()),
        ..Default::default()
    };
    let result1 = orchestrator
        .write(
            &batch,
            "test.parquet",
            None,
            &mock_user,
            Some(contract_json),
        )
        .await;
    assert!(matches!(result1, Err(WriteError::MissingPurpose)));

    // Test with empty string
    let result2 = orchestrator
        .write(
            &batch,
            "test.parquet",
            Some("   "),
            &mock_user,
            Some(contract_json),
        )
        .await;
    assert!(matches!(result2, Err(WriteError::MissingPurpose)));
}

#[tokio::test]
async fn test_write_orchestrator_lint_rejects_type_regex_and_bounds() {
    use holonomy_core::linter::validator::LinterError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingMockUploader {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl StorageUploader for CountingMockUploader {
        async fn upload_stream(
            &self,
            _key: &str,
            _rx: tokio::sync::mpsc::Receiver<StreamItem>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let upload_calls = Arc::new(AtomicUsize::new(0));
    let uploader = Arc::new(CountingMockUploader {
        calls: upload_calls.clone(),
    });
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::new(std::time::Duration::from_secs(10))),
        Arc::new(common::MockKmsProvider),
    ));
    let audit_buffer = Arc::new(AuditRingBuffer::new(10));
    let governance_manager = Arc::new(GovernanceManager::new(Arc::new(
        common::MockSchemaRegistryProvider,
    )));
    let policy_manager = Arc::new(
        holonomy_core::manager::policy_manager::PolicyManager::new_dangerously_allow_unsigned(
            Arc::new(common::MockPolicyProvider),
        ),
    );

    let orchestrator = WriteOrchestrator::new(
        audit_buffer,
        crypto_manager,
        uploader,
        governance_manager,
        policy_manager,
    );

    let contract_json = r#"{
        "name": "strict_users",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int32", "required": true },
            { "name": "email", "type": "string", "required": true, "regex": "^[^@]+@[^@]+\\.[^@]+$" },
            { "name": "age", "type": "int32", "required": true, "range": { "min": 0.0, "max": 120.0 } }
        ]
    }"#;

    // 1. Mismatched column type (id is Utf8 instead of int32)
    let bad_type_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Utf8, false),
        Field::new("email", DataType::Utf8, false),
        Field::new("age", DataType::Int32, false),
    ]));
    let bad_type_batch = RecordBatch::try_new(
        bad_type_schema,
        vec![
            Arc::new(StringArray::from(vec!["not-an-int"])),
            Arc::new(StringArray::from(vec!["alice@example.com"])),
            Arc::new(Int32Array::from(vec![30])),
        ],
    )
    .unwrap();
    let res_type = orchestrator
        .write(
            &bad_type_batch,
            "strict_users.parquet",
            Some("etl_ingest"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("user_hash".to_string()),
                ..Default::default()
            },
            Some(contract_json),
        )
        .await;
    assert!(
        matches!(res_type, Err(WriteError::LintFailed(ref errs)) if errs.contains(&LinterError::TypeMismatch("id".to_string()))),
        "Expected TypeMismatch for id, got: {:?}",
        res_type
    );

    // 2. Regex violation (invalid email format)
    let valid_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
        Field::new("age", DataType::Int32, false),
    ]));
    let bad_regex_batch = RecordBatch::try_new(
        valid_schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["not-an-email"])),
            Arc::new(Int32Array::from(vec![30])),
        ],
    )
    .unwrap();
    let res_regex = orchestrator
        .write(
            &bad_regex_batch,
            "strict_users.parquet",
            Some("etl_ingest"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("user_hash".to_string()),
                ..Default::default()
            },
            Some(contract_json),
        )
        .await;
    assert!(
        matches!(res_regex, Err(WriteError::LintFailed(ref errs)) if errs.contains(&LinterError::RegexViolation("email".to_string(), 0))),
        "Expected RegexViolation for email at row 0, got: {:?}",
        res_regex
    );

    // 3. Numeric bounds violation (age out of [0, 120])
    let bad_bounds_batch = RecordBatch::try_new(
        valid_schema,
        vec![
            Arc::new(Int32Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["alice@example.com"])),
            Arc::new(Int32Array::from(vec![150])),
        ],
    )
    .unwrap();
    let res_bounds = orchestrator
        .write(
            &bad_bounds_batch,
            "strict_users.parquet",
            Some("etl_ingest"),
            &holonomy_core::auth::jwt_validator::UserContext {
                sub: Some("user_hash".to_string()),
                ..Default::default()
            },
            Some(contract_json),
        )
        .await;
    assert!(
        matches!(res_bounds, Err(WriteError::LintFailed(ref errs)) if errs.contains(&LinterError::RangeViolation("age".to_string(), 0))),
        "Expected RangeViolation for age at row 0, got: {:?}",
        res_bounds
    );

    assert_eq!(
        upload_calls.load(Ordering::SeqCst),
        0,
        "Uploader must never be invoked when pre-encryption linting fails"
    );
}
