use arrow::array::{Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use ed25519_dalek::SigningKey;
use holonomy_core::audit::ring_buffer::Action;
use holonomy_core::auth::offline_token::{OfflineTokenClaims, issue_offline_token};
use holonomy_core::config::resolver::{
    ResolvedAuthConfig, ResolvedConfiguration, ResolvedPolicyConfig, ResolvedTelemetryConfig,
};
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::policy::manifest::PolicyEnvelope;
use holonomy_core::policy::signer::sign_manifest;
use holonomy_core::runtime::{build_engine_state_async, resolve_caller_context};
use holonomy_core::schema::local_registry::LocalSchemaRegistryProvider;
use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

struct MemoryUploader(Arc<Mutex<HashMap<String, Vec<u8>>>>);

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
                    self.0.lock().unwrap().insert(key.to_string(), buf);
                    return Ok(());
                }
            }
        }
        Err("Missing Success signal".into())
    }
}

fn sign_env(sk: &[u8; 32], payload: &str) -> String {
    let sig = sign_manifest(payload, sk).unwrap();
    serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: payload.to_string(),
    })
    .unwrap()
}

#[tokio::test]
async fn test_local_signed_policies_local_contract_registry_and_jsonl_audit_flush() {
    let policy_dir = tempdir().unwrap();
    let audit_dir = tempdir().unwrap();
    let audit_file = audit_dir.path().join("nested").join("audit.jsonl");

    let policy_sk = SigningKey::from_bytes(&[71u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    let auth_sk = SigningKey::from_bytes(&[72u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());

    // Hierarchical signed policies: Global + Domain
    fs::write(
        policy_dir.path().join("holonomy_master_policy.json"),
        sign_env(
            &policy_sk.to_bytes(),
            r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
        ),
    )
    .unwrap();
    fs::create_dir_all(policy_dir.path().join("analytics")).unwrap();
    fs::write(
        policy_dir.path().join("analytics/holonomy_policy.json"),
        sign_env(
            &policy_sk.to_bytes(),
            r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
        ),
    )
    .unwrap();

    // Publish contract into LocalSchemaRegistryProvider (same file:// dir)
    let target = "file:///analytics/events/part-0.parquet";
    let contract = r#"{
        "name": "events",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "event", "type": "string", "required": true}
        ]
    }"#;
    let reg = LocalSchemaRegistryProvider::new(policy_dir.path().to_path_buf());
    reg.publish_contract(target, contract).unwrap();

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
    cfg.telemetry = ResolvedTelemetryConfig {
        endpoint: format!("file://{}", audit_file.display()),
        auth_token: None,
    };

    let state = build_engine_state_async(&cfg).await.unwrap();
    let now = chrono::Utc::now().timestamp();
    let jwt = issue_offline_token(
        &OfflineTokenClaims {
            sub: "carol@example.com".to_string(),
            roles: vec!["data-eng".to_string()],
            allowed_purposes: Some(vec!["ingest".to_string()]),
            iat: now - 5,
            exp: now + 3600,
        },
        &auth_sk.to_bytes(),
    )
    .unwrap();
    let user_ctx = resolve_caller_context(Some(&jwt), Some(target), &cfg)
        .await
        .unwrap();

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("event", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int32Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["click"])),
        ],
    )
    .unwrap();

    let files = Arc::new(Mutex::new(HashMap::new()));
    let orch = WriteOrchestrator::from_engine_state(&state, Arc::new(MemoryUploader(files)));
    orch.write(&batch, target, Some("ingest"), &user_ctx, None)
        .await
        .expect("should resolve contract from LocalSchemaRegistryProvider and write");

    // Synchronously flush buffered audit events (shared lock guarantees in-flight writes finish before returning)
    let _ = state.flush_audit().unwrap();
    let content = fs::read_to_string(&audit_file).expect(
        "JSONL audit file must exist immediately after flush_audit() returns with zero sleep",
    );
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected strict 1-line JSONL, got: {}",
        content
    );
    let rec: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(rec["user_hash"], "carol@example.com");
    assert_eq!(rec["trust_level"], "offline_signed");
    assert_eq!(rec["action"], serde_json::to_value(Action::Write).unwrap());
    assert_eq!(rec["business_purpose"], "ingest");
}

#[test]
fn test_sync_build_engine_state_flushes_jsonl_without_tokio_runtime() {
    let policy_dir = tempdir().unwrap();
    let audit_dir = tempdir().unwrap();
    let audit_file = audit_dir.path().join("sync_audit.jsonl");

    let policy_sk = SigningKey::from_bytes(&[81u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    fs::write(
        policy_dir.path().join("holonomy_master_policy.json"),
        sign_env(
            &policy_sk.to_bytes(),
            r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
        ),
    )
    .unwrap();

    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.auth.provider = "declared".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };
    cfg.telemetry = ResolvedTelemetryConfig {
        endpoint: format!("file://{}", audit_file.display()),
        auth_token: None,
    };

    let state = holonomy_core::runtime::build_engine_state(&cfg).unwrap();
    state
        .audit_buffer
        .push(holonomy_core::audit::ring_buffer::AuditEvent {
            timestamp: chrono::Utc::now(),
            user_hash: "sync-user".to_string(),
            trust_level: holonomy_core::auth::jwt_validator::IdentityTrustLevel::Declared,
            file_signature: "file:///sync.parquet".to_string(),
            accessed_columns: Some(vec!["id".to_string()]),
            business_purpose: "test".to_string(),
            action: Action::Read,
        });
    let _ = state.flush_audit().unwrap();
    let content = fs::read_to_string(&audit_file).unwrap();
    assert_eq!(content.lines().count(), 1);
    let rec: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
    assert_eq!(rec["user_hash"], "sync-user");
}

#[tokio::test(flavor = "current_thread")]
async fn test_build_engine_state_does_not_panic_on_current_thread_runtime() {
    let policy_dir = tempdir().unwrap();
    let policy_sk = SigningKey::from_bytes(&[82u8; 32]);
    let policy_pk_hex = hex::encode(policy_sk.verifying_key().to_bytes());
    fs::write(
        policy_dir.path().join("holonomy_master_policy.json"),
        sign_env(
            &policy_sk.to_bytes(),
            r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
        ),
    )
    .unwrap();

    let mut cfg = ResolvedConfiguration::default();
    cfg.kms.provider = "none".to_string();
    cfg.auth.provider = "declared".to_string();
    cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", policy_dir.path().display()),
        public_key: policy_pk_hex,
        ..Default::default()
    };

    let state = holonomy_core::runtime::build_engine_state(&cfg).unwrap();
    assert_eq!(state.kms_provider_name, "none");
}

#[tokio::test]
async fn test_unsigned_local_opt_in_guards() {
    let dir = tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[80u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());

    // 1. Rejected on S3 bucket
    let mut s3_cfg = ResolvedConfiguration::default();
    s3_cfg.kms.provider = "none".to_string();
    s3_cfg.policy = ResolvedPolicyConfig {
        central_bucket: "s3://prod-policy-bucket".to_string(),
        allow_unsigned_local: true,
        ..Default::default()
    };
    assert!(build_engine_state_async(&s3_cfg).await.is_err());

    // 2. Rejected when [policy] public_key is also configured
    let mut both_cfg = ResolvedConfiguration::default();
    both_cfg.kms.provider = "none".to_string();
    both_cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", dir.path().display()),
        public_key: pk_hex,
        allow_unsigned_local: true,
        ..Default::default()
    };
    assert!(build_engine_state_async(&both_cfg).await.is_err());

    // 3. Succeeds strictly on file:// + no public_key + explicit guardrail_only manifest
    fs::write(
        dir.path().join("holonomy_master_policy.json"),
        r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#,
    )
    .unwrap();
    let mut ok_cfg = ResolvedConfiguration::default();
    ok_cfg.kms.provider = "none".to_string();
    ok_cfg.auth.provider = "declared".to_string();
    ok_cfg.policy = ResolvedPolicyConfig {
        central_bucket: format!("file://{}", dir.path().display()),
        allow_unsigned_local: true,
        ..Default::default()
    };
    let state = build_engine_state_async(&ok_cfg).await.unwrap();
    let discovered = state
        .policy_manager
        .discover_policies("file:///a.parquet")
        .unwrap();
    assert_eq!(discovered.len(), 1);

    // 4. Fails closed if unsigned manifest requests required encryption
    fs::write(
        dir.path().join("holonomy_master_policy.json"),
        r#"{"version":"1.0","principals":{},"encryption":{"required_tags":["pii"]}}"#,
    )
    .unwrap();
    assert!(
        state
            .policy_manager
            .discover_policies("file:///a.parquet")
            .is_err()
    );
}
