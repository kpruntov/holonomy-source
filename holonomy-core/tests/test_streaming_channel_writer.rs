use arrow::array::{BinaryArray, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use holonomy_core::audit::ring_buffer::{Action, AuditRingBuffer};
use holonomy_core::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::ingestion::local_file_provider::file_uri_to_local_path;
use holonomy_core::local_kms::keyfile::KeyfileKmsAdapter;
use holonomy_core::manager::channel_writer::{
    ChannelWriter, STREAMING_CHUNK_SIZE, STREAMING_ROW_GROUP_ROWS,
};
use holonomy_core::manager::crypto_manager::CryptoManager;
use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::manager::sidecar::SidecarMetadata;
use holonomy_core::manager::write_orchestrator::{WriteError, WriteOrchestrator};
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::policy::signer::sign_manifest;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::properties::{WriterProperties, WriterVersion};
use rand::Rng;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct ChunkRecordingUploader {
    chunks: Arc<Mutex<Vec<usize>>>,
    data: Arc<Mutex<Vec<u8>>>,
    saw_success: Arc<Mutex<bool>>,
    upload_finished: Arc<Mutex<bool>>,
    first_chunk_notify: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl StorageUploader for ChunkRecordingUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(chunk) => {
                    let mut chunks = self.chunks.lock().unwrap();
                    let was_empty = chunks.is_empty();
                    chunks.push(chunk.len());
                    drop(chunks);
                    if was_empty {
                        self.first_chunk_notify.notify_waiters();
                    }
                    self.data.lock().unwrap().extend_from_slice(&chunk);
                }
                StreamItem::Success => {
                    *self.saw_success.lock().unwrap() = true;
                    break;
                }
            }
        }
        *self.upload_finished.lock().unwrap() = true;
        Ok(())
    }
}

struct LocalTestUploader;

#[async_trait::async_trait]
impl StorageUploader for LocalTestUploader {
    async fn upload_stream(
        &self,
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let dest = file_uri_to_local_path(key)?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension("holonomy_tmp");
        let mut buf = Vec::new();
        let mut ok = false;
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(chunk) => buf.extend_from_slice(&chunk),
                StreamItem::Success => {
                    ok = true;
                    break;
                }
            }
        }
        if !ok {
            let _ = std::fs::remove_file(&tmp);
            return Err("aborted before Success".into());
        }
        std::fs::write(&tmp, buf)?;
        std::fs::rename(&tmp, &dest)?;
        Ok(())
    }
}

struct StaticPolicyProvider {
    signed_json: String,
}

impl PolicyProvider for StaticPolicyProvider {
    fn discover_policies(&self, _target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        Ok(vec![(PolicyLevel::Global, self.signed_json.clone())])
    }
}

struct EmptySchemaRegistry;

impl SchemaRegistryProvider for EmptySchemaRegistry {
    fn resolve_contract(&self, _target: &str) -> Option<String> {
        None
    }
}

fn make_incompressible_batch(rows: usize, payload_len: usize, start_id: i64) -> RecordBatch {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("payload", DataType::Binary, false),
    ]));
    let ids: Vec<i64> = (start_id..start_id + rows as i64).collect();
    let mut rng = rand::rng();
    let mut raw = vec![0u8; rows * payload_len];
    rng.fill_bytes(&mut raw);
    let slices: Vec<&[u8]> = raw.chunks_exact(payload_len).collect();
    RecordBatch::try_new(
        schema,
        vec![
            Arc::new(Int64Array::from(ids)),
            Arc::new(BinaryArray::from_vec(slices)),
        ],
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_streaming_channel_writer_uniform_8mib_chunks_and_131k_row_groups() {
    let uploader = Arc::new(ChunkRecordingUploader::default());
    let props = WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_max_row_group_row_count(Some(STREAMING_ROW_GROUP_ROWS))
        .build();

    let batch1 = make_incompressible_batch(70_000, 150, 0);
    let batch2 = make_incompressible_batch(70_000, 150, 70_000);
    let mut writer = ChannelWriter::spawn_streaming(
        batch1.schema(),
        Some(props),
        uploader.clone(),
        "stream.parquet".to_string(),
        STREAMING_CHUNK_SIZE,
    );

    writer.send(batch1).await.unwrap();
    writer.send(batch2).await.unwrap();

    // Wait deterministically for the first 8 MiB chunk to stream BEFORE finish() is called.
    tokio::time::timeout(
        Duration::from_secs(10),
        uploader.first_chunk_notify.notified(),
    )
    .await
    .expect("timed out waiting for incremental chunk before finish()");
    let pre_finish_chunks = uploader.chunks.lock().unwrap().clone();
    assert!(
        !pre_finish_chunks.is_empty(),
        "expected chunks to stream incrementally before finish()"
    );
    assert!(
        pre_finish_chunks
            .iter()
            .all(|&sz| sz == STREAMING_CHUNK_SIZE),
        "all pre-finish chunks must be exact 8 MiB, got {:?}",
        pre_finish_chunks
    );

    let total_bytes = writer.finish().await.unwrap();
    assert!(*uploader.saw_success.lock().unwrap());
    let chunks = uploader.chunks.lock().unwrap().clone();
    assert!(chunks.len() >= 2, "expected >= 2 chunks, got {:?}", chunks);
    for &sz in &chunks[..chunks.len() - 1] {
        assert_eq!(sz, STREAMING_CHUNK_SIZE, "non-final chunk must be 8 MiB");
    }
    let tail = *chunks.last().unwrap();
    assert!(tail > 0 && tail <= STREAMING_CHUNK_SIZE);

    let data = uploader.data.lock().unwrap().clone();
    assert_eq!(data.len() as u64, total_bytes);
    let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(data)).unwrap();
    assert!(
        builder.metadata().num_row_groups() >= 2,
        "expected >= 2 row groups for 140_000 rows with max 131_072"
    );
    let rows: usize = builder
        .build()
        .unwrap()
        .map(|b| b.unwrap().num_rows())
        .sum();
    assert_eq!(rows, 140_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_streaming_channel_writer_abort_and_join_drops_without_success() {
    let uploader = Arc::new(ChunkRecordingUploader::default());
    let batch = make_incompressible_batch(10_000, 1024, 0);
    let mut writer = ChannelWriter::spawn_streaming(
        batch.schema(),
        None,
        uploader.clone(),
        "abort.parquet".to_string(),
        STREAMING_CHUNK_SIZE,
    );
    writer.send(batch).await.unwrap();
    writer.abort_and_join().await;

    assert!(
        *uploader.upload_finished.lock().unwrap(),
        "abort_and_join must wait for upload task completion"
    );
    assert!(
        !*uploader.saw_success.lock().unwrap(),
        "aborted upload must never receive StreamItem::Success"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_streaming_write_session_emits_sidecar_and_aborts_on_batch2_lint_error() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let kek = Zeroizing::new([0x44u8; 32]);
    let kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://stream_kek".to_string(), &key_dir)
            .unwrap()
            .with_key("local://stream_kek", kek),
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

    let secret = [42u8; 32];
    let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
    let pub_key = signing.verifying_key().to_bytes();
    let payload = serde_json::json!({
        "version": "1.0",
        "roles": {},
        "encryption": {
            "mode": "required",
            "required_columns": ["email"],
            "required_tags": []
        }
    })
    .to_string();
    let signature = sign_manifest(&payload, &secret).unwrap();
    let signed_json = serde_json::to_string(&PolicyEnvelope { payload, signature }).unwrap();

    let policy_mgr = Arc::new(
        PolicyManager::with_public_key(Arc::new(StaticPolicyProvider { signed_json }), pub_key)
            .with_cache_ttl_secs(900),
    );
    let gov_mgr = Arc::new(GovernanceManager::new(Arc::new(EmptySchemaRegistry)));
    let audit = Arc::new(AuditRingBuffer::new(16));
    let orch = WriteOrchestrator::new(
        audit.clone(),
        cm,
        Arc::new(LocalTestUploader),
        gov_mgr,
        policy_mgr,
    )
    .with_runtime_config(
        Some("local://stream_kek".to_string()),
        HashMap::new(),
        false,
        false,
        None,
    );

    let contract_json = serde_json::json!({
        "name": "users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": true},
            {"name": "email", "type": "string", "required": true}
        ]
    })
    .to_string();
    let user_ctx = UserContext {
        sub: Some("producer@example.com".to_string()),
        client_id: None,
        email: Some("producer@example.com".to_string()),
        principals: vec!["producer".to_string()],
        trust_level: IdentityTrustLevel::Declared,
        allowed_purposes: None,
        token_lifetime_secs: None,
        extra: HashMap::new(),
    };

    let good_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch1 = RecordBatch::try_new(
        good_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["a@example.com"])),
        ],
    )
    .unwrap();
    let batch2 = RecordBatch::try_new(
        good_schema,
        vec![
            Arc::new(Int64Array::from(vec![2])),
            Arc::new(StringArray::from(vec!["b@example.com"])),
        ],
    )
    .unwrap();

    // 1. Clean multi-batch write produces Parquet + _holonomy_keys.json + Action::Write.
    let ok_dir = dir.path().join("ok");
    std::fs::create_dir_all(&ok_dir).unwrap();
    let ok_path = ok_dir.join("users.parquet");
    let ok_uri = format!("file://{}", ok_path.to_string_lossy());
    let mut session = orch
        .open_streaming_write(
            &batch1,
            &ok_uri,
            &ok_uri,
            Some("ingest"),
            &user_ctx,
            Some(&contract_json),
        )
        .await
        .unwrap();
    session.write_batch(batch2).await.unwrap();
    let bytes = session.close().await.unwrap();
    assert!(bytes > 0);
    assert!(ok_path.is_file());
    let sidecar_path = ok_dir.join("_holonomy_keys.json");
    assert!(sidecar_path.is_file());
    let sidecar: SidecarMetadata =
        serde_json::from_slice(&std::fs::read(&sidecar_path).unwrap()).unwrap();
    assert!(sidecar.keys.iter().any(|k| k.column == "__footer__"));
    assert!(sidecar.keys.iter().any(|k| k.column == "email"));
    assert_eq!(audit.pop().unwrap().action, Action::Write);

    // 2. Batch-2 lint failure deterministically aborts with zero output/temp/sidecar/audit.
    let bad_dir = dir.path().join("bad");
    std::fs::create_dir_all(&bad_dir).unwrap();
    let bad_path = bad_dir.join("users.parquet");
    let bad_uri = format!("file://{}", bad_path.to_string_lossy());
    let bad_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Utf8, false), // wrong type!
        Field::new("email", DataType::Utf8, false),
    ]));
    let bad_batch2 = RecordBatch::try_new(
        bad_schema,
        vec![
            Arc::new(StringArray::from(vec!["not_int"])),
            Arc::new(StringArray::from(vec!["x@example.com"])),
        ],
    )
    .unwrap();
    let mut bad_session = orch
        .open_streaming_write(
            &batch1,
            &bad_uri,
            &bad_uri,
            Some("ingest"),
            &user_ctx,
            Some(&contract_json),
        )
        .await
        .unwrap();
    let err = bad_session.write_batch(bad_batch2).await.unwrap_err();
    assert!(matches!(err, WriteError::LintFailed(_)));
    // Must already be cleaned up deterministically before any extra abort() call.
    assert!(!bad_path.exists());
    assert!(!bad_dir.join("_holonomy_keys.json").exists());
    assert!(std::fs::read_dir(&bad_dir).unwrap().next().is_none());
    assert!(audit.is_empty());
    bad_session.abort().await;
}
