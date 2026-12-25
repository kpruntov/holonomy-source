// @trace TASK-017
// @trace TASK-040
// @trace TASK-041
// @trace TASK-042
// @trace TASK-079
// @trace TASK-115
// @trace TASK-122

use crate::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};
use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use crate::crypto::pkmt1::KeyMaterialFormat;
use crate::crypto::pme_encrypt::{PmeEncryptor, S3MultipartUploader, StorageUploader, StreamItem};
use crate::linter::validator::{DataContract, LinterError, Validator};
use crate::local_kms::mock_guard::guard_mock_target;
use crate::manager::channel_writer::{
    ChannelWriter, ChunkedStreamSink, STREAMING_CHUNK_SIZE, STREAMING_ROW_GROUP_ROWS,
};
use crate::manager::crypto_manager::CryptoManager;
use crate::manager::governance_manager::GovernanceManager;
use crate::manager::policy_manager::{PolicyManager, TableEncryptionMode};
use crate::manager::sidecar::{SidecarKeyEntry, SidecarMetadata};
use crate::table::field_mapping::embed_parquet_field_ids;
use crate::table::scan_task::{IcebergTableWriteRequest, WrittenTableDataFile};
use arrow::array::RecordBatchReader;
use arrow::record_batch::RecordBatch;
use chrono::Utc;
use parquet::arrow::ArrowWriter;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum WriteError {
    #[error(
        "Missing purpose metadata. A valid purpose string is required for all read/write operations."
    )]
    MissingPurpose,
    #[error(
        "Missing data contract. A valid contract must be provided via GovernanceManager, a local .holonomy_contract.json file, or explicitly passed."
    )]
    MissingContract,
    #[error("Invalid data contract format: {0}")]
    InvalidContract(String),
    #[error("Linting failed: {0:?}")]
    LintFailed(Vec<LinterError>),
    #[error("Access Denied: {0}")]
    AccessDenied(String),
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Upload failed: {0}")]
    UploadFailed(String),
    #[error("Audit error: failed to record critical security audit event")]
    AuditFailed,
    #[error("Parquet serialization error: {0}")]
    SerializationError(String),
}

struct PreparedWritePlan {
    validator: Validator,
    valid_purpose: String,
    user_hash: String,
    trust_level: IdentityTrustLevel,
    props: parquet::file::properties::WriterProperties,
    sidecar_entries: Vec<SidecarKeyEntry>,
    needs_mock_guard: bool,
}

/// Stateful bounded-memory streaming write session backed by `ChannelWriter::spawn_streaming`.
/// Emits `_holonomy_keys.json` sidecar and `Action::Write` audit record strictly on clean `close()`.
pub struct StreamingWriteSession {
    target: String,
    validator: Validator,
    channel_writer: Option<ChannelWriter>,
    uploader: Arc<dyn StorageUploader>,
    audit_buffer: Arc<AuditRingBuffer>,
    user_hash: String,
    trust_level: IdentityTrustLevel,
    purpose: String,
    sidecar_entries: Vec<SidecarKeyEntry>,
    sidecar_uri: Option<String>,
    sidecar_deks: Arc<dashmap::DashMap<String, SidecarMetadata>>,
    aborted: bool,
}

impl StreamingWriteSession {
    async fn abort_in_place(&mut self) {
        self.aborted = true;
        if let Some(writer) = self.channel_writer.take() {
            writer.abort_and_join().await;
        }
    }

    /// Validates and streams one `RecordBatch`. On lint or send error, deterministically aborts
    /// and awaits background upload cleanup before returning `Err`.
    pub async fn write_batch(&mut self, batch: RecordBatch) -> Result<(), WriteError> {
        if self.aborted {
            return Err(WriteError::UploadFailed(
                "Writer aborted after a previous error and cannot accept further batches"
                    .to_string(),
            ));
        }
        let lint_errors = self.validator.validate(&batch);
        if !lint_errors.is_empty() {
            self.abort_in_place().await;
            return Err(WriteError::LintFailed(lint_errors));
        }
        let send_res = match self.channel_writer.as_mut() {
            Some(writer) => writer.send(batch).await,
            None => Err("Writer channel is already closed".to_string()),
        };
        if let Err(err) = send_res {
            self.abort_in_place().await;
            return Err(WriteError::UploadFailed(err));
        }
        Ok(())
    }

    /// Aborts the stream and awaits cleanup of multipart uploads / local temp files.
    pub async fn abort(mut self) {
        self.abort_in_place().await;
    }

    /// Finalizes the Parquet stream, uploads `_holonomy_keys.json` if encrypted, and emits audit.
    pub async fn close(mut self) -> Result<u64, WriteError> {
        if self.aborted {
            return Err(WriteError::UploadFailed(
                "Writer aborted after a previous error".to_string(),
            ));
        }
        let writer = self
            .channel_writer
            .take()
            .ok_or_else(|| WriteError::UploadFailed("Writer already closed".to_string()))?;
        let bytes = writer.finish().await.map_err(WriteError::UploadFailed)?;

        if !self.sidecar_entries.is_empty()
            && let Some(ref sidecar_uri) = self.sidecar_uri
        {
            // Merge into existing in-process / local directory sidecar so multiple sequential
            // writers in the same directory do not drop earlier writers' entries.
            let mut merged = self
                .sidecar_deks
                .get(sidecar_uri)
                .map(|r| r.value().clone())
                .unwrap_or_default();
            if merged.keys.is_empty()
                && crate::ingestion::local_file_provider::is_local_uri_or_path(sidecar_uri)
                && let Ok(path) =
                    crate::ingestion::local_file_provider::file_uri_to_local_path(sidecar_uri)
                && let Ok(raw) = std::fs::read_to_string(path)
                && let Ok(existing) = serde_json::from_str::<SidecarMetadata>(&raw)
            {
                merged = existing;
            }
            for entry in std::mem::take(&mut self.sidecar_entries) {
                if !merged.keys.contains(&entry) {
                    merged.keys.push(entry);
                }
            }
            let json = serde_json::to_vec(&merged)
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            tx.send(StreamItem::Data(json)).await.map_err(|e| {
                WriteError::UploadFailed(format!("Sidecar upload channel closed: {}", e))
            })?;
            tx.send(StreamItem::Success).await.map_err(|e| {
                WriteError::UploadFailed(format!("Sidecar upload channel closed: {}", e))
            })?;
            self.uploader
                .upload_stream(sidecar_uri, rx)
                .await
                .map_err(|e| WriteError::UploadFailed(format!("Sidecar upload failed: {:?}", e)))?;
            self.sidecar_deks.insert(sidecar_uri.clone(), merged);
        }

        self.audit_buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: self.user_hash,
            trust_level: self.trust_level,
            file_signature: self.target,
            accessed_columns: None,
            business_purpose: self.purpose,
            action: Action::Write,
        });

        Ok(bytes)
    }
}

pub struct WriteOrchestrator {
    audit_buffer: Arc<AuditRingBuffer>,
    crypto_manager: Arc<CryptoManager>,
    uploader: Arc<dyn StorageUploader>,
    governance_manager: Arc<GovernanceManager>,
    policy_manager: Arc<PolicyManager>,
    default_kms_key_id: Option<String>,
    kms_key_aliases: HashMap<String, String>,
    is_mock_kms: bool,
    is_mock_auth: bool,
    storage_endpoint: Option<String>,
    pub sidecar_deks: Arc<dashmap::DashMap<String, crate::manager::sidecar::SidecarMetadata>>,
}

impl WriteOrchestrator {
    pub fn new(
        audit_buffer: Arc<AuditRingBuffer>,
        crypto_manager: Arc<CryptoManager>,
        uploader: Arc<dyn StorageUploader>,
        governance_manager: Arc<GovernanceManager>,
        policy_manager: Arc<PolicyManager>,
    ) -> Self {
        Self {
            audit_buffer,
            crypto_manager,
            uploader,
            governance_manager,
            policy_manager,
            default_kms_key_id: None,
            kms_key_aliases: HashMap::new(),
            is_mock_kms: false,
            is_mock_auth: false,
            storage_endpoint: None,
            sidecar_deks: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Attaches runtime KMS key-alias routing and mock-guard posture settings.
    pub fn with_runtime_config(
        mut self,
        default_kms_key_id: Option<String>,
        kms_key_aliases: HashMap<String, String>,
        is_mock_kms: bool,
        is_mock_auth: bool,
        storage_endpoint: Option<String>,
    ) -> Self {
        self.default_kms_key_id = default_kms_key_id;
        self.kms_key_aliases = kms_key_aliases;
        self.is_mock_kms = is_mock_kms;
        self.is_mock_auth = is_mock_auth;
        self.storage_endpoint = storage_endpoint;
        self
    }

    /// Constructs a `WriteOrchestrator` wired directly from the shared `EngineState`.
    pub fn from_engine_state(
        state: &crate::runtime::EngineState,
        uploader: Arc<dyn StorageUploader>,
    ) -> Self {
        Self::new(
            state.audit_buffer.clone(),
            state.crypto_manager.clone(),
            uploader,
            state.governance_manager.clone(),
            state.policy_manager.clone(),
        )
        .with_runtime_config(
            state.default_kms_key_id.clone(),
            state.kms_key_aliases.clone(),
            state.is_mock_kms(),
            state.is_mock_auth(),
            state.storage_endpoint.clone(),
        )
    }

    fn tags_for_column<'a>(contract: &'a DataContract, col_name: &str) -> &'a [String] {
        contract
            .columns
            .iter()
            .find(|c| c.name == col_name)
            .and_then(|c| c.tags.as_deref())
            .unwrap_or(&[])
    }

    fn needs_mock_guard(&self, user_ctx: &UserContext) -> bool {
        self.is_mock_kms
            || self.is_mock_auth
            || self.crypto_manager.requires_target_uri_guard()
            || user_ctx.trust_level == IdentityTrustLevel::Mock
    }

    fn enforce_mock_guard_if_active(
        &self,
        user_ctx: &UserContext,
        target_uri: &str,
        effective_endpoint: Option<&str>,
    ) -> Result<(), WriteError> {
        if self.needs_mock_guard(user_ctx) {
            guard_mock_target(Some(target_uri), effective_endpoint, "Write")
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
        }
        Ok(())
    }

    async fn prepare_write_plan(
        &self,
        batch: &RecordBatch,
        target: &str,
        purpose: Option<&str>,
        user_ctx: &UserContext,
        explicit_contract_json: Option<&str>,
        max_row_group_row_count: Option<usize>,
    ) -> Result<PreparedWritePlan, WriteError> {
        let user_hash = user_ctx.identity();
        let valid_purpose = match purpose {
            Some(p) if !p.trim().is_empty() => p.trim().to_string(),
            _ => return Err(WriteError::MissingPurpose),
        };

        // Hierarchical Contract Resolution: Registry > explicit > local fallback
        let contract_str = if let Some(canonical) = self.governance_manager.resolve_contract(target)
        {
            canonical
        } else if let Some(explicit) = explicit_contract_json {
            explicit.to_string()
        } else if let Ok(local_file) = std::fs::read_to_string(".holonomy_contract.json") {
            local_file
        } else {
            return Err(WriteError::MissingContract);
        };

        let validator = Validator::from_json(&contract_str)
            .map_err(|e| WriteError::InvalidContract(format!("Invalid contract: {}", e)))?;

        let lint_errors = validator.validate(batch);
        if !lint_errors.is_empty() {
            return Err(WriteError::LintFailed(lint_errors));
        }

        let merged_policy = self
            .policy_manager
            .resolve_cached_policy_stack(target)
            .map_err(|e| WriteError::EncryptionFailed(format!("Policy discovery failed: {}", e)))?;

        GovernanceManager::check_credential_constraints(
            user_ctx,
            &merged_policy,
            Some(&valid_purpose),
        )
        .map_err(|e| WriteError::AccessDenied(e.to_string()))?;

        let mut columns_to_encrypt = self
            .policy_manager
            .resolve_columns_to_encrypt(&validator.contract, &merged_policy);
        columns_to_encrypt.retain(|col| batch.schema().field_with_name(col).is_ok());

        let encryption_mode = PolicyManager::classify_encryption_mode(&merged_policy);
        let should_encrypt =
            !columns_to_encrypt.is_empty() || encryption_mode == TableEncryptionMode::Required;

        self.enforce_mock_guard_if_active(user_ctx, target, self.storage_endpoint.as_deref())?;

        let mut sidecar_entries = Vec::new();
        let mut props_builder = if should_encrypt {
            let footer_key_id = PolicyManager::resolve_footer_key_id(
                &merged_policy,
                &self.kms_key_aliases,
                self.default_kms_key_id.as_deref(),
            )
            .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

            // @trace TASK-070
            let footer_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                &self.crypto_manager,
                validator.contract.name.as_str(),
                &valid_purpose,
                "__footer__",
                &user_hash,
                KeyMaterialFormat::Holonomy,
                footer_key_id.as_deref(),
                Some(target),
            )
            .await
            .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

            let mut column_deks = HashMap::new();
            let mut wrapped_column_deks = HashMap::new();
            let mut column_master_key_ids = HashMap::new();
            for col in &columns_to_encrypt {
                let tags = Self::tags_for_column(&validator.contract, col);
                let col_key_id = PolicyManager::resolve_column_key_id(
                    &merged_policy,
                    col,
                    tags,
                    &self.kms_key_aliases,
                    self.default_kms_key_id.as_deref(),
                )
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

                let col_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                    &self.crypto_manager,
                    validator.contract.name.as_str(),
                    &valid_purpose,
                    col,
                    &user_hash,
                    KeyMaterialFormat::Holonomy,
                    col_key_id.as_deref(),
                    Some(target),
                )
                .await
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
                column_deks.insert(col.clone(), col_dek.plaintext);
                wrapped_column_deks.insert(col.clone(), col_dek.wrapped);
                if let Some(kid) = col_key_id {
                    column_master_key_ids.insert(col.clone(), kid);
                }
            }

            use base64::Engine;
            let make_aad = |col_name: &str| {
                let mut aad = std::collections::BTreeMap::new();
                aad.insert("tool".to_string(), "holonomy".to_string());
                aad.insert("dataset".to_string(), validator.contract.name.clone());
                aad.insert("column".to_string(), col_name.to_string());
                aad
            };

            sidecar_entries.push(SidecarKeyEntry {
                purpose: valid_purpose.clone(),
                column: "__footer__".to_string(),
                wrapped_dek: base64::engine::general_purpose::STANDARD.encode(&footer_dek.wrapped),
                master_key_id: footer_key_id.clone(),
                aad: Some(make_aad("__footer__")),
            });
            for (col, dek) in &wrapped_column_deks {
                sidecar_entries.push(SidecarKeyEntry {
                    purpose: valid_purpose.clone(),
                    column: col.clone(),
                    wrapped_dek: base64::engine::general_purpose::STANDARD.encode(dek),
                    master_key_id: column_master_key_ids
                        .get(col)
                        .cloned()
                        .or_else(|| footer_key_id.clone()),
                    aad: Some(make_aad(col)),
                });
            }

            let mut encryptor = PmeEncryptor::new(
                validator.contract.name.clone(),
                footer_dek.plaintext,
                footer_dek.wrapped,
                column_deks,
                wrapped_column_deks,
            )
            .with_master_key_id(footer_key_id)
            .with_column_master_key_ids(column_master_key_ids);
            if let Some(max_rows) = max_row_group_row_count {
                encryptor = encryptor.with_max_row_group_row_count(Some(max_rows));
            }
            encryptor.get_writer_properties_builder()
        } else {
            let mut b = parquet::file::properties::WriterProperties::builder()
                .set_writer_version(parquet::file::properties::WriterVersion::PARQUET_2_0);
            if let Some(max_rows) = max_row_group_row_count {
                b = b.set_max_row_group_row_count(Some(max_rows));
            }
            b
        };

        let kv_metadata = Self::build_tags_kv_metadata(&validator.contract);
        if !kv_metadata.is_empty() {
            props_builder = props_builder.set_key_value_metadata(Some(kv_metadata));
        }

        Ok(PreparedWritePlan {
            validator,
            valid_purpose,
            user_hash,
            trust_level: user_ctx.trust_level,
            props: props_builder.build(),
            sidecar_entries,
            needs_mock_guard: self.needs_mock_guard(user_ctx),
        })
    }

    /// Validates `first_batch`, resolves policy/contract/DEKs, and opens a bounded-memory
    /// streaming write session flushing `STREAMING_ROW_GROUP_ROWS`-row groups in exact
    /// `STREAMING_CHUNK_SIZE` (`8 MiB`) multipart chunks.
    pub async fn open_streaming_write(
        &self,
        first_batch: &RecordBatch,
        target: &str,
        target_key: &str,
        purpose: Option<&str>,
        user_ctx: &UserContext,
        explicit_contract_json: Option<&str>,
    ) -> Result<StreamingWriteSession, WriteError> {
        let plan = self
            .prepare_write_plan(
                first_batch,
                target,
                purpose,
                user_ctx,
                explicit_contract_json,
                Some(STREAMING_ROW_GROUP_ROWS),
            )
            .await?;

        let sidecar_uri = if !plan.sidecar_entries.is_empty() {
            let uri = crate::schema::key_boundaries::sidecar_uri_for_parquet(target);
            if let Some(ref s_uri) = uri
                && plan.needs_mock_guard
            {
                guard_mock_target(
                    Some(s_uri),
                    self.storage_endpoint.as_deref(),
                    "WriteSidecar",
                )
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
            }
            uri
        } else {
            None
        };

        let mut channel_writer = ChannelWriter::spawn_streaming(
            first_batch.schema(),
            Some(plan.props),
            self.uploader.clone(),
            target_key.to_string(),
            STREAMING_CHUNK_SIZE,
        );
        if let Err(err) = channel_writer.send(first_batch.clone()).await {
            channel_writer.abort_and_join().await;
            return Err(WriteError::UploadFailed(err));
        }

        Ok(StreamingWriteSession {
            target: target.to_string(),
            validator: plan.validator,
            channel_writer: Some(channel_writer),
            uploader: self.uploader.clone(),
            audit_buffer: self.audit_buffer.clone(),
            user_hash: plan.user_hash,
            trust_level: plan.trust_level,
            purpose: plan.valid_purpose,
            sidecar_entries: plan.sidecar_entries,
            sidecar_uri,
            sidecar_deks: self.sidecar_deks.clone(),
            aborted: false,
        })
    }

    // @trace TASK-057
    pub async fn write(
        &self,
        batch: &RecordBatch,
        target: &str,
        purpose: Option<&str>,
        user_ctx: &UserContext,
        explicit_contract_json: Option<&str>,
    ) -> Result<(), WriteError> {
        let plan = self
            .prepare_write_plan(
                batch,
                target,
                purpose,
                user_ctx,
                explicit_contract_json,
                None,
            )
            .await?;

        if !plan.sidecar_entries.is_empty() {
            let partition_root = if let Some(idx) = target.rfind('/') {
                target[..idx].trim_end_matches('/')
            } else {
                target.trim_end_matches('/')
            };
            let mut sidecar = self
                .sidecar_deks
                .entry(partition_root.to_string())
                .or_default();
            for key in plan.sidecar_entries {
                if !sidecar.keys.contains(&key) {
                    sidecar.keys.push(key);
                }
            }
        }

        let props = plan.props;

        // Step 5 & 7: Serialize DataFrame to Arrow Buffer and stream to S3 (Zero-Copy)
        // @trace TASK-039
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let chunk_size = STREAMING_CHUNK_SIZE;
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_written_clone = bytes_written.clone();
        let aborted_flag = Arc::new(AtomicBool::new(false));
        let aborted_flag_clone = aborted_flag.clone();
        let tail_send_failed = Arc::new(AtomicBool::new(false));
        let tail_send_failed_clone = tail_send_failed.clone();

        let batch_clone = batch.clone();
        let schema_clone = batch.schema();

        let tx_clone = tx.clone();
        let write_task = tokio::task::spawn_blocking(move || {
            let writer_sink = ChunkedStreamSink::new(
                chunk_size,
                tx_clone.clone(),
                aborted_flag_clone.clone(),
                tail_send_failed_clone.clone(),
                bytes_written_clone,
            );

            let mut writer =
                ArrowWriter::try_new(writer_sink, schema_clone, Some(props)).map_err(|e| {
                    aborted_flag_clone.store(true, Ordering::Release);
                    WriteError::SerializationError(e.to_string())
                })?;
            writer.write(&batch_clone).map_err(|e| {
                aborted_flag_clone.store(true, Ordering::Release);
                WriteError::SerializationError(e.to_string())
            })?;
            writer.close().map_err(|e| {
                aborted_flag_clone.store(true, Ordering::Release);
                WriteError::SerializationError(e.to_string())
            })?;

            if tail_send_failed_clone.load(Ordering::Acquire) {
                return Err(WriteError::UploadFailed(
                    "Upload stream closed while flushing tail chunk".to_string(),
                ));
            }

            // Explicitly signal success to the upload task
            let _ = tx_clone.blocking_send(StreamItem::Success);

            Ok::<(), WriteError>(())
        });

        // Drop our end of `tx` so the channel closes if the write_task panics.
        drop(tx);

        let target_copy = target.to_string();
        let upload_future = self.uploader.upload_stream(&target_copy, rx);
        let (upload_res, write_res) = tokio::join!(upload_future, write_task);

        // Surface upload errors before secondary "upload channel closed" serializer errors.
        upload_res.map_err(|e| WriteError::UploadFailed(format!("{:#?}", e)))?;
        write_res.map_err(|_| WriteError::SerializationError("Task panicked".to_string()))??;

        self.audit_buffer.push(AuditEvent {
            timestamp: Utc::now(),
            user_hash: plan.user_hash,
            trust_level: plan.trust_level,
            file_signature: target_copy,
            accessed_columns: None,
            business_purpose: plan.valid_purpose,
            action: Action::Write,
        });

        Ok(())
    }

    fn build_tags_kv_metadata(contract: &DataContract) -> Vec<parquet::file::metadata::KeyValue> {
        let mut kv_metadata = Vec::new();
        for col in &contract.columns {
            if let Some(tags) = &col.tags
                && !tags.is_empty()
            {
                let tags_str = tags.join(",");
                kv_metadata.push(parquet::file::metadata::KeyValue::new(
                    format!("holonomy.tags.{}", col.name),
                    tags_str,
                ));
            }
        }
        kv_metadata
    }

    fn parse_bucket_and_key(uri: &str) -> Result<(String, String), WriteError> {
        let trimmed = uri.trim();
        let lower = trimmed.to_ascii_lowercase();
        let rest_offset = if lower.starts_with("s3a://") {
            6
        } else if lower.starts_with("s3://") || lower.starts_with("r2://") {
            5
        } else {
            return Err(WriteError::UploadFailed(format!(
                "Expected s3://, s3a://, or r2:// URI for object upload, got '{}'",
                trimmed
            )));
        };
        let without_scheme = &trimmed[rest_offset..];
        let slash_idx = without_scheme.find('/').ok_or_else(|| {
            WriteError::UploadFailed(format!("Missing object key in URI '{}'", trimmed))
        })?;
        let bucket = without_scheme[..slash_idx].to_string();
        let key = without_scheme[slash_idx + 1..].to_string();
        if bucket.is_empty() || key.is_empty() {
            return Err(WriteError::UploadFailed(format!(
                "Invalid bucket/key in URI '{}'",
                trimmed
            )));
        }
        Ok((bucket, key))
    }

    fn resolve_table_target_uri(
        target_file_uri: &str,
        has_vended_credentials: bool,
    ) -> Result<(Option<String>, String), WriteError> {
        let trimmed = target_file_uri.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("file://") {
            if has_vended_credentials {
                return Err(WriteError::UploadFailed(
                    "Vended S3 credentials cannot be used with local file:// targets".to_string(),
                ));
            }
            return Ok((None, trimmed.to_string()));
        }
        let (bucket, key) = Self::parse_bucket_and_key(trimmed)?;
        Ok((Some(bucket), key))
    }

    /// Validates `batch` against the table's contract, embeds `PARQUET:field_id` metadata,
    /// applies fail-closed table-scoped PME encryption (`PKMT1` or Holonomy format),
    /// and uploads a single Iceberg data file for atomic catalog snapshot commitment.
    pub async fn write_table_data_file(
        &self,
        batch: &RecordBatch,
        request: &IcebergTableWriteRequest,
        purpose: Option<&str>,
        user_ctx: &UserContext,
        explicit_contract_json: Option<&str>,
    ) -> Result<WrittenTableDataFile, WriteError> {
        let reader: Box<dyn RecordBatchReader + Send> =
            Box::new(arrow::record_batch::RecordBatchIterator::new(
                std::iter::once(Ok(batch.clone())),
                batch.schema(),
            ));
        self.write_table_data_file_stream(
            reader,
            request,
            purpose,
            user_ctx,
            explicit_contract_json,
        )
        .await
    }

    /// Streams batches from `reader`, validates every batch against the table contract before
    /// writing, embeds `PARQUET:field_id` metadata, encrypts with PME, and uploads atomically.
    pub async fn write_table_data_file_stream(
        &self,
        mut reader: Box<dyn RecordBatchReader + Send>,
        request: &IcebergTableWriteRequest,
        purpose: Option<&str>,
        user_ctx: &UserContext,
        explicit_contract_json: Option<&str>,
    ) -> Result<WrittenTableDataFile, WriteError> {
        let user_hash = user_ctx.identity();
        let valid_purpose = match purpose {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => return Err(WriteError::MissingPurpose),
        };

        // Resolve canonical registry -> explicit caller contract -> ambient CWD fallback.
        let contract_str = if let Some(canonical) = self
            .governance_manager
            .resolve_table_contract(&request.table_identifier, Some(&request.table_location))
        {
            canonical
        } else if let Some(explicit) = explicit_contract_json {
            explicit.to_string()
        } else if let Ok(local_file) = std::fs::read_to_string(".holonomy_contract.json") {
            local_file
        } else {
            return Err(WriteError::MissingContract);
        };

        let validator = Validator::from_json(&contract_str)
            .map_err(|e| WriteError::InvalidContract(format!("Invalid contract: {}", e)))?;

        // Pull and validate the first non-empty batch BEFORE KMS wrapping, auditing, or upload.
        let mut first_batch: Option<RecordBatch> = None;
        for next in &mut reader {
            let b = next.map_err(|e| WriteError::SerializationError(e.to_string()))?;
            if b.num_rows() > 0 {
                first_batch = Some(b);
                break;
            }
        }
        let first_batch = first_batch.ok_or_else(|| {
            WriteError::SerializationError(
                "Cannot write an empty stream to an Iceberg data file".to_string(),
            )
        })?;

        let lint_errors = validator.validate(&first_batch);
        if !lint_errors.is_empty() {
            return Err(WriteError::LintFailed(lint_errors));
        }

        let (merged_policy, encryption_mode) = self
            .policy_manager
            .resolve_table_scoped_policy(&request.table_location, Some(&request.table_identifier))
            .map_err(|e| {
                WriteError::EncryptionFailed(format!("Policy resolution failed: {}", e))
            })?;

        GovernanceManager::check_credential_constraints(
            user_ctx,
            &merged_policy,
            Some(valid_purpose),
        )
        .map_err(|e| WriteError::AccessDenied(e.to_string()))?;

        let annotated_schema =
            embed_parquet_field_ids(first_batch.schema().as_ref(), &request.field_id_map)
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;

        let mut columns_to_encrypt = self
            .policy_manager
            .resolve_columns_to_encrypt(&validator.contract, &merged_policy);
        columns_to_encrypt.retain(|col| first_batch.schema().field_with_name(col).is_ok());

        let should_encrypt =
            !columns_to_encrypt.is_empty() || encryption_mode == TableEncryptionMode::Required;

        // Parse & validate target storage URI before allocating DEKs, spawning tasks, or auditing.
        let (parsed_bucket, object_key) = Self::resolve_table_target_uri(
            &request.target_file_uri,
            request.vended_credentials.is_some(),
        )?;

        let effective_endpoint = match &request.vended_credentials {
            Some(vended) => vended.endpoint.as_deref(),
            None => self.storage_endpoint.as_deref(),
        };
        self.enforce_mock_guard_if_active(user_ctx, &request.target_file_uri, effective_endpoint)?;

        let mut props_builder = if should_encrypt {
            let default_kid = request
                .master_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(self.default_kms_key_id.as_deref());

            let footer_key_id = PolicyManager::resolve_footer_key_id(
                &merged_policy,
                &self.kms_key_aliases,
                default_kid,
            )
            .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

            let footer_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                &self.crypto_manager,
                validator.contract.name.as_str(),
                valid_purpose,
                "__footer__",
                &user_hash,
                request.key_material_format,
                footer_key_id.as_deref(),
                Some(&request.target_file_uri),
            )
            .await
            .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

            let mut column_deks = HashMap::new();
            let mut wrapped_column_deks = HashMap::new();
            let mut column_master_key_ids = HashMap::new();
            for col in &columns_to_encrypt {
                let tags = Self::tags_for_column(&validator.contract, col);
                let col_key_id = PolicyManager::resolve_column_key_id(
                    &merged_policy,
                    col,
                    tags,
                    &self.kms_key_aliases,
                    default_kid,
                )
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;

                let col_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                    &self.crypto_manager,
                    validator.contract.name.as_str(),
                    valid_purpose,
                    col,
                    &user_hash,
                    request.key_material_format,
                    col_key_id.as_deref(),
                    Some(&request.target_file_uri),
                )
                .await
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
                column_deks.insert(col.clone(), col_dek.plaintext);
                wrapped_column_deks.insert(col.clone(), col_dek.wrapped);
                if let Some(kid) = col_key_id {
                    column_master_key_ids.insert(col.clone(), kid);
                }
            }

            let mut encryptor = PmeEncryptor::new(
                validator.contract.name.clone(),
                footer_dek.plaintext,
                footer_dek.wrapped,
                column_deks,
                wrapped_column_deks,
            )
            .with_master_key_id(footer_key_id.clone())
            .with_column_master_key_ids(column_master_key_ids)
            .with_max_row_group_row_count(Some(1_048_576));
            if request.key_material_format == KeyMaterialFormat::Pkmt1 {
                let master_key_id = footer_key_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        WriteError::EncryptionFailed(
                            "PKMT1 key material requires a non-empty master_key_id".to_string(),
                        )
                    })?;
                encryptor = encryptor
                    .with_pkmt1_master_key_id(master_key_id)
                    .with_pkmt1_utf8_wire_dek(
                        self.crypto_manager.wrapped_dek_is_utf8_wire_string(),
                    );
            }
            encryptor.get_writer_properties_builder()
        } else {
            parquet::file::properties::WriterProperties::builder()
                .set_writer_version(parquet::file::properties::WriterVersion::PARQUET_2_0)
                .set_max_row_group_row_count(Some(1_048_576))
        };

        let kv_metadata = Self::build_tags_kv_metadata(&validator.contract);
        if !kv_metadata.is_empty() {
            props_builder = props_builder.set_key_value_metadata(Some(kv_metadata));
        }
        let props = props_builder.build();

        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let chunk_size = STREAMING_CHUNK_SIZE;
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_written_clone = bytes_written.clone();
        let rows_written = Arc::new(AtomicU64::new(0));
        let rows_written_clone = rows_written.clone();
        let stream_failed = Arc::new(AtomicBool::new(false));
        let stream_failed_clone = stream_failed.clone();
        let tail_send_failed = Arc::new(AtomicBool::new(false));
        let tail_send_failed_clone = tail_send_failed.clone();

        let schema_clone = annotated_schema.clone();
        let tx_clone = tx.clone();
        let write_task = tokio::task::spawn_blocking(move || {
            let writer_sink = ChunkedStreamSink::new(
                chunk_size,
                tx_clone.clone(),
                stream_failed_clone.clone(),
                tail_send_failed_clone.clone(),
                bytes_written_clone,
            );

            let mut writer = ArrowWriter::try_new(writer_sink, schema_clone.clone(), Some(props))
                .map_err(|e| {
                stream_failed_clone.store(true, Ordering::Release);
                WriteError::SerializationError(e.to_string())
            })?;

            let mut write_annotated = |raw_batch: RecordBatch| -> Result<(), WriteError> {
                rows_written_clone.fetch_add(raw_batch.num_rows() as u64, Ordering::Relaxed);
                let annotated =
                    RecordBatch::try_new(schema_clone.clone(), raw_batch.columns().to_vec())
                        .map_err(|e| {
                            stream_failed_clone.store(true, Ordering::Release);
                            WriteError::SerializationError(e.to_string())
                        })?;
                writer.write(&annotated).map_err(|e| {
                    stream_failed_clone.store(true, Ordering::Release);
                    WriteError::SerializationError(e.to_string())
                })
            };

            write_annotated(first_batch)?;

            for next in reader {
                let batch = next.map_err(|e| {
                    stream_failed_clone.store(true, Ordering::Release);
                    WriteError::SerializationError(e.to_string())
                })?;
                if batch.num_rows() == 0 {
                    continue;
                }
                let batch_errors = validator.validate(&batch);
                if !batch_errors.is_empty() {
                    stream_failed_clone.store(true, Ordering::Release);
                    return Err(WriteError::LintFailed(batch_errors));
                }
                write_annotated(batch)?;
            }

            writer.close().map_err(|e| {
                stream_failed_clone.store(true, Ordering::Release);
                WriteError::SerializationError(e.to_string())
            })?;

            if tail_send_failed_clone.load(Ordering::Acquire) {
                return Err(WriteError::UploadFailed(
                    "Upload stream closed while flushing tail chunk".to_string(),
                ));
            }

            let _ = tx_clone.blocking_send(StreamItem::Success);
            Ok::<(), WriteError>(())
        });

        drop(tx);

        let (upload_res, write_res) = if let Some(vended) = &request.vended_credentials {
            let bucket = parsed_bucket.ok_or_else(|| {
                WriteError::UploadFailed("Missing bucket for vended upload".to_string())
            })?;
            let vended_uploader =
                S3MultipartUploader::new_with_vended_credentials(bucket, vended, Some(chunk_size));
            tokio::join!(vended_uploader.upload_stream(&object_key, rx), write_task)
        } else {
            tokio::join!(self.uploader.upload_stream(&object_key, rx), write_task)
        };

        let write_outcome =
            write_res.map_err(|_| WriteError::SerializationError("Task panicked".to_string()))?;
        if let Err(err @ WriteError::LintFailed(_)) = write_outcome {
            return Err(err);
        }
        // Surface upload errors before secondary "upload channel closed" serializer errors.
        upload_res.map_err(|e| WriteError::UploadFailed(format!("{:#?}", e)))?;
        write_outcome?;

        let event = AuditEvent {
            timestamp: Utc::now(),
            user_hash,
            trust_level: user_ctx.trust_level,
            file_signature: request.target_file_uri.clone(),
            accessed_columns: None,
            business_purpose: valid_purpose.to_string(),
            action: Action::Write,
        };
        self.audit_buffer.push(event);

        Ok(WrittenTableDataFile {
            file_uri: request.target_file_uri.clone(),
            record_count: rows_written.load(Ordering::Relaxed),
            file_size_in_bytes: bytes_written.load(Ordering::Relaxed),
            encrypted_columns: columns_to_encrypt,
        })
    }

    pub async fn flush_partition(&self, partition_root: &str) -> Result<(), WriteError> {
        let normalized = partition_root.trim_end_matches('/');
        if let Some((_, sidecar)) = self.sidecar_deks.remove(normalized) {
            let target_key = format!("{}/_holonomy_keys.json", normalized);
            if self.is_mock_kms
                || self.is_mock_auth
                || self.crypto_manager.requires_target_uri_guard()
            {
                guard_mock_target(
                    Some(&target_key),
                    self.storage_endpoint.as_deref(),
                    "FlushPartition",
                )
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
            }
            let json = serde_json::to_string(&sidecar)
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;

            let (tx, rx) = tokio::sync::mpsc::channel(2);
            tx.send(StreamItem::Data(json.into_bytes()))
                .await
                .map_err(|e| {
                    WriteError::UploadFailed(format!("Sidecar upload channel closed: {}", e))
                })?;
            tx.send(StreamItem::Success).await.map_err(|e| {
                WriteError::UploadFailed(format!("Sidecar upload channel closed: {}", e))
            })?;

            self.uploader
                .upload_stream(&target_key, rx)
                .await
                .map_err(|e| WriteError::UploadFailed(format!("{:?}", e)))?;
        }
        Ok(())
    }
}
