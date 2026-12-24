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
use crate::manager::crypto_manager::CryptoManager;
use crate::manager::governance_manager::GovernanceManager;
use crate::manager::policy_manager::{PolicyManager, TableEncryptionMode};
use crate::table::field_mapping::embed_parquet_field_ids;
use crate::table::scan_task::{IcebergTableWriteRequest, WrittenTableDataFile};
use arrow::array::RecordBatchReader;
use arrow::record_batch::RecordBatch;
use chrono::Utc;
use parquet::arrow::ArrowWriter;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

// @trace TASK-039
struct ChannelWriter {
    buffer: Vec<u8>,
    chunk_size: usize,
    tx: tokio::sync::mpsc::Sender<StreamItem>,
    has_failed: bool,
    failed_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    bytes_written: Arc<AtomicU64>,
}

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        self.bytes_written
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        while self.buffer.len() >= self.chunk_size {
            let remaining = self.buffer.split_off(self.chunk_size);
            let chunk = std::mem::replace(&mut self.buffer, remaining);
            if self.tx.blocking_send(StreamItem::Data(chunk)).is_err() {
                self.has_failed = true;
                return Err(std::io::Error::other("Channel closed"));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Defer partial chunk flushing until `ChannelWriter::drop` after `ArrowWriter::close`,
        // preventing undersized (< 5 MiB) non-final multipart S3 uploads during `flush()`.
        Ok(())
    }
}

impl ChannelWriter {
    fn flush_final(&mut self) {
        let externally_failed = self
            .failed_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed));
        if !self.buffer.is_empty() && !self.has_failed && !externally_failed {
            let chunk = std::mem::take(&mut self.buffer);
            if self.tx.blocking_send(StreamItem::Data(chunk)).is_err() {
                self.has_failed = true;
            }
        }
    }
}

impl Drop for ChannelWriter {
    fn drop(&mut self) {
        self.flush_final();
    }
}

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

    fn enforce_mock_guard_if_active(
        &self,
        user_ctx: &UserContext,
        target_uri: &str,
        effective_endpoint: Option<&str>,
    ) -> Result<(), WriteError> {
        if self.is_mock_kms
            || self.is_mock_auth
            || self.crypto_manager.requires_target_uri_guard()
            || user_ctx.trust_level == IdentityTrustLevel::Mock
        {
            guard_mock_target(Some(target_uri), effective_endpoint, "Write")
                .map_err(|e| WriteError::EncryptionFailed(e.to_string()))?;
        }
        Ok(())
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
        let user_hash = user_ctx.identity();
        let valid_purpose = match purpose {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => return Err(WriteError::MissingPurpose),
        };

        // Step 2 & 3: Validate (Hierarchical Contract Resolution: Registry > explicit > local fallback)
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

        // Fetch the effective policy
        let discovered_policies = self
            .policy_manager
            .discover_policies(target)
            .map_err(|e| WriteError::EncryptionFailed(format!("Policy discovery failed: {}", e)))?;
        let merged_policy = self
            .policy_manager
            .merge_layers(&discovered_policies)
            .map_err(|e| WriteError::EncryptionFailed(format!("Policy merge failed: {}", e)))?;

        // Enforce credential purpose & TTL bounds identically on writes and reads.
        GovernanceManager::check_credential_constraints(
            user_ctx,
            &merged_policy,
            Some(valid_purpose),
        )
        .map_err(|e| WriteError::AccessDenied(e.to_string()))?;

        // @trace TASK-071
        let mut columns_to_encrypt = self
            .policy_manager
            .resolve_columns_to_encrypt(&validator.contract, &merged_policy);
        columns_to_encrypt.retain(|col| batch.schema().field_with_name(col).is_ok());

        let encryption_mode = PolicyManager::classify_encryption_mode(&merged_policy);
        let should_encrypt =
            !columns_to_encrypt.is_empty() || encryption_mode == TableEncryptionMode::Required;

        self.enforce_mock_guard_if_active(user_ctx, target, self.storage_endpoint.as_deref())?;

        let partition_root = if let Some(idx) = target.rfind('/') {
            target[..idx].trim_end_matches('/')
        } else {
            target.trim_end_matches('/')
        };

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
                valid_purpose,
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
                    valid_purpose,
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

            use crate::manager::sidecar::SidecarKeyEntry;
            use base64::Engine;

            let make_aad = |col_name: &str| {
                let mut aad = std::collections::BTreeMap::new();
                aad.insert("tool".to_string(), "holonomy".to_string());
                aad.insert("dataset".to_string(), validator.contract.name.clone());
                aad.insert("column".to_string(), col_name.to_string());
                aad
            };

            let mut keys_to_append = vec![SidecarKeyEntry {
                purpose: valid_purpose.to_string(),
                column: "__footer__".to_string(),
                wrapped_dek: base64::engine::general_purpose::STANDARD.encode(&footer_dek.wrapped),
                master_key_id: footer_key_id.clone(),
                aad: Some(make_aad("__footer__")),
            }];

            for (col, dek) in &wrapped_column_deks {
                keys_to_append.push(SidecarKeyEntry {
                    purpose: valid_purpose.to_string(),
                    column: col.clone(),
                    wrapped_dek: base64::engine::general_purpose::STANDARD.encode(dek),
                    master_key_id: column_master_key_ids
                        .get(col)
                        .cloned()
                        .or_else(|| footer_key_id.clone()),
                    aad: Some(make_aad(col)),
                });
            }

            {
                let mut sidecar = self
                    .sidecar_deks
                    .entry(partition_root.to_string())
                    .or_default();
                for key in keys_to_append {
                    if !sidecar.keys.contains(&key) {
                        sidecar.keys.push(key);
                    }
                }
            }

            let encryptor = PmeEncryptor::new(
                validator.contract.name.clone(),
                footer_dek.plaintext,
                footer_dek.wrapped,
                column_deks,
                wrapped_column_deks,
            )
            .with_master_key_id(footer_key_id)
            .with_column_master_key_ids(column_master_key_ids);
            encryptor.get_writer_properties_builder()
        } else {
            parquet::file::properties::WriterProperties::builder()
                .set_writer_version(parquet::file::properties::WriterVersion::PARQUET_2_0)
        };

        // Extract semantic tags from DataContract and inject into KeyValue metadata
        let kv_metadata = Self::build_tags_kv_metadata(&validator.contract);

        if !kv_metadata.is_empty() {
            props_builder = props_builder.set_key_value_metadata(Some(kv_metadata));
        }

        let props = props_builder.build();

        // Step 5 & 7: Serialize DataFrame to Arrow Buffer and stream to S3 (Zero-Copy)
        // @trace TASK-039
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let chunk_size = 5 * 1024 * 1024; // 5MB minimum for S3 multipart
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_written_clone = bytes_written.clone();

        let batch_clone = batch.clone();
        let schema_clone = batch.schema();

        let tx_clone = tx.clone();
        let write_task = tokio::task::spawn_blocking(move || {
            let writer_sink = ChannelWriter {
                buffer: Vec::with_capacity(chunk_size),
                chunk_size,
                tx: tx_clone.clone(),
                has_failed: false,
                failed_flag: None,
                bytes_written: bytes_written_clone,
            };

            let mut writer = ArrowWriter::try_new(writer_sink, schema_clone, Some(props))
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;
            writer
                .write(&batch_clone)
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;
            writer
                .close()
                .map_err(|e| WriteError::SerializationError(e.to_string()))?;

            // Explicitly signal success to the upload task
            let _ = tx_clone.blocking_send(StreamItem::Success);

            Ok::<(), WriteError>(())
        });

        // Step 8: Record write audit event *before* remote side effect
        let event = AuditEvent {
            timestamp: Utc::now(),
            user_hash,
            trust_level: user_ctx.trust_level,
            file_signature: target.to_string(),
            accessed_columns: None,
            business_purpose: valid_purpose.to_string(),
            action: Action::Write,
        };

        self.audit_buffer.push(event);

        // Step 7: Upload encrypted payload to S3
        let target_copy = target.to_string();

        // We must drop our end of `tx` so the channel closes if the write_task panics
        drop(tx);

        let upload_future = self.uploader.upload_stream(&target_copy, rx);

        let (upload_res, write_res) = tokio::join!(upload_future, write_task);

        write_res.map_err(|_| WriteError::SerializationError("Task panicked".to_string()))??;
        upload_res.map_err(|e| WriteError::UploadFailed(format!("{:#?}", e)))?;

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
        let chunk_size = 5 * 1024 * 1024;
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_written_clone = bytes_written.clone();
        let rows_written = Arc::new(AtomicU64::new(0));
        let rows_written_clone = rows_written.clone();
        let stream_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream_failed_clone = stream_failed.clone();

        let schema_clone = annotated_schema.clone();
        let tx_clone = tx.clone();
        let write_task = tokio::task::spawn_blocking(move || {
            let writer_sink = ChannelWriter {
                buffer: Vec::with_capacity(chunk_size),
                chunk_size,
                tx: tx_clone.clone(),
                has_failed: false,
                failed_flag: Some(stream_failed_clone.clone()),
                bytes_written: bytes_written_clone,
            };

            let mut writer = ArrowWriter::try_new(writer_sink, schema_clone.clone(), Some(props))
                .map_err(|e| {
                stream_failed_clone.store(true, Ordering::Relaxed);
                WriteError::SerializationError(e.to_string())
            })?;

            let mut write_annotated = |raw_batch: RecordBatch| -> Result<(), WriteError> {
                rows_written_clone.fetch_add(raw_batch.num_rows() as u64, Ordering::Relaxed);
                let annotated =
                    RecordBatch::try_new(schema_clone.clone(), raw_batch.columns().to_vec())
                        .map_err(|e| {
                            stream_failed_clone.store(true, Ordering::Relaxed);
                            WriteError::SerializationError(e.to_string())
                        })?;
                writer.write(&annotated).map_err(|e| {
                    stream_failed_clone.store(true, Ordering::Relaxed);
                    WriteError::SerializationError(e.to_string())
                })
            };

            write_annotated(first_batch)?;

            for next in reader {
                let batch = next.map_err(|e| {
                    stream_failed_clone.store(true, Ordering::Relaxed);
                    WriteError::SerializationError(e.to_string())
                })?;
                if batch.num_rows() == 0 {
                    continue;
                }
                let batch_errors = validator.validate(&batch);
                if !batch_errors.is_empty() {
                    stream_failed_clone.store(true, Ordering::Relaxed);
                    return Err(WriteError::LintFailed(batch_errors));
                }
                write_annotated(batch)?;
            }

            writer.close().map_err(|e| {
                stream_failed_clone.store(true, Ordering::Relaxed);
                WriteError::SerializationError(e.to_string())
            })?;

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

        write_res.map_err(|_| WriteError::SerializationError("Task panicked".to_string()))??;
        upload_res.map_err(|e| WriteError::UploadFailed(format!("{:#?}", e)))?;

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
