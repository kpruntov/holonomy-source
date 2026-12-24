// @trace TASK-119
use arrow::pyarrow::PyArrowType;
use arrow::record_batch::RecordBatch;
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::{
    PmeEncryptor, S3MultipartUploader, StorageUploader, StreamItem,
};
use holonomy_core::ingestion::local_file_provider::file_uri_to_local_path;
use holonomy_core::linter::validator::{DataContract, Validator};
use holonomy_core::local_kms::mock_guard::guard_mock_target;
use holonomy_core::manager::channel_writer::ChannelWriter;
use holonomy_core::manager::governance_manager::GovernanceManager;
use holonomy_core::manager::policy_manager::{PolicyManager, TableEncryptionMode};
use holonomy_core::runtime::{get_engine_state, resolve_caller_context};
use pyo3::prelude::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;

use crate::{get_runtime, is_file_uri, parse_target};

static LOCAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

enum WriterInitError {
    Value(String),
    Runtime(String),
}

impl From<WriterInitError> for PyErr {
    fn from(err: WriterInitError) -> Self {
        match err {
            WriterInitError::Value(msg) => pyo3::exceptions::PyValueError::new_err(msg),
            WriterInitError::Runtime(msg) => pyo3::exceptions::PyRuntimeError::new_err(msg),
        }
    }
}

fn tags_for_column<'a>(contract: &'a DataContract, col_name: &str) -> &'a [String] {
    contract
        .columns
        .iter()
        .find(|c| c.name == col_name)
        .and_then(|c| c.tags.as_deref())
        .unwrap_or(&[])
}

struct WriterState {
    channel_writer: ChannelWriter,
    result_rx: oneshot::Receiver<Result<Vec<u8>, parquet::errors::ParquetError>>,
    validator: Validator,
    target_key: String,
    file_signature: String,
    uploader: Arc<dyn StorageUploader>,
    user_hash: String,
    trust_level: IdentityTrustLevel,
    purpose: String,
}

#[pyclass]
pub struct Writer {
    target: String,
    user_context: Option<String>,
    purpose: Option<String>,
    contract_json: Option<String>,
    state: Option<WriterState>,
    aborted: bool,
}

#[pymethods]
impl Writer {
    #[new]
    #[pyo3(signature = (target, user_context=None, purpose=None, contract_json=None))]
    fn new(
        target: String,
        user_context: Option<String>,
        purpose: Option<String>,
        contract_json: Option<String>,
    ) -> PyResult<Self> {
        Ok(Self {
            target,
            user_context,
            purpose,
            contract_json,
            state: None,
            aborted: false,
        })
    }

    fn __enter__(slf: Py<Self>, _py: Python<'_>) -> PyResult<Py<Self>> {
        Ok(slf)
    }

    fn write_batch(&mut self, py: Python<'_>, batch: PyArrowType<RecordBatch>) -> PyResult<()> {
        if self.aborted {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Writer aborted after a previous error and cannot accept further batches",
            ));
        }

        let batch = batch.0;

        if self.state.is_none() {
            let engine_state =
                get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            let rt = get_runtime();
            let config = holonomy_core::config::resolver::get_config();
            let target_clone = self.target.clone();
            let user_ctx_opt = self.user_context.clone();
            let purpose_opt = self.purpose.clone();
            let explicit_contract = self.contract_json.clone();
            let batch_for_init = batch.clone();

            let state_result: Result<WriterState, WriterInitError> = py.detach(move || {
                rt.block_on(async move {
                    let valid_purpose = match purpose_opt.as_deref() {
                        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
                        _ => return Err(WriterInitError::Value("MissingPurpose".to_string())),
                    };

                    let user_ctx = resolve_caller_context(
                        user_ctx_opt.as_deref(),
                        Some(&target_clone),
                        config,
                    )
                    .await
                    .map_err(WriterInitError::Runtime)?;
                    let user_hash = user_ctx.identity();

                    // Canonical contract precedence: Registry > explicit contract_json > local fallback
                    let contract_str = if let Some(canonical) = engine_state
                        .governance_manager
                        .resolve_contract(&target_clone)
                    {
                        canonical
                    } else if let Some(explicit) = explicit_contract {
                        explicit
                    } else if let Ok(local_file) =
                        std::fs::read_to_string(".holonomy_contract.json")
                    {
                        local_file
                    } else {
                        return Err(WriterInitError::Value("MissingContract".to_string()));
                    };

                    let validator = Validator::from_json(&contract_str)
                        .map_err(|e| WriterInitError::Value(format!("InvalidContract: {}", e)))?;

                    let lint_errors = validator.validate(&batch_for_init);
                    if !lint_errors.is_empty() {
                        return Err(WriterInitError::Value(format!(
                            "LintFailed: {:?}",
                            lint_errors
                        )));
                    }

                    let discovered_policies = engine_state
                        .policy_manager
                        .discover_policies(&target_clone)
                        .map_err(|e| {
                            WriterInitError::Runtime(format!("Policy discovery failed: {}", e))
                        })?;
                    engine_state
                        .policy_manager
                        .verify_signatures(&discovered_policies)
                        .map_err(|e| {
                            WriterInitError::Runtime(format!(
                                "Policy signature verification failed: {}",
                                e
                            ))
                        })?;
                    let merged_policy = engine_state
                        .policy_manager
                        .merge_layers(&discovered_policies)
                        .map_err(|e| {
                            WriterInitError::Runtime(format!("Policy merge failed: {}", e))
                        })?;

                    GovernanceManager::check_credential_constraints(
                        &user_ctx,
                        &merged_policy,
                        Some(&valid_purpose),
                    )
                    .map_err(|e| WriterInitError::Runtime(e.to_string()))?;

                    if engine_state.is_mock_kms()
                        || engine_state.is_mock_auth()
                        || engine_state.crypto_manager.requires_target_uri_guard()
                        || user_ctx.trust_level == IdentityTrustLevel::Mock
                    {
                        guard_mock_target(
                            Some(&target_clone),
                            engine_state.storage_endpoint.as_deref(),
                            "Write",
                        )
                        .map_err(|e| WriterInitError::Runtime(e.to_string()))?;
                    }

                    // Validate target URI and construct storage uploader only after all security checks pass.
                    let (uploader, target_key): (Arc<dyn StorageUploader>, String) =
                        if is_file_uri(&target_clone) {
                            let local_path = file_uri_to_local_path(&target_clone)
                                .map_err(WriterInitError::Value)?;
                            (
                                Arc::new(LocalFileUploader {
                                    target_path: local_path,
                                }),
                                target_clone.clone(),
                            )
                        } else {
                            let storage_endpoint = if config.storage.endpoint.is_empty() {
                                None
                            } else {
                                Some(config.storage.endpoint.clone())
                            };
                            let storage_region = if config.storage.region.is_empty() {
                                None
                            } else {
                                Some(config.storage.region.clone())
                            };
                            let (bucket, key, endpoint) =
                                parse_target(&target_clone, storage_endpoint);
                            (
                                Arc::new(
                                    S3MultipartUploader::new(
                                        bucket,
                                        endpoint,
                                        storage_region,
                                        None,
                                        None,
                                    )
                                    .await,
                                ),
                                key,
                            )
                        };

                    let mut columns_to_encrypt = engine_state
                        .policy_manager
                        .resolve_columns_to_encrypt(&validator.contract, &merged_policy);
                    columns_to_encrypt
                        .retain(|col| batch_for_init.schema().field_with_name(col).is_ok());

                    let encryption_mode = PolicyManager::classify_encryption_mode(&merged_policy);
                    let should_encrypt = !columns_to_encrypt.is_empty()
                        || encryption_mode == TableEncryptionMode::Required;

                    let mut props_builder = if should_encrypt {
                        let footer_key_id = PolicyManager::resolve_footer_key_id(
                            &merged_policy,
                            &engine_state.kms_key_aliases,
                            engine_state.default_kms_key_id.as_deref(),
                        )
                        .map_err(|e| WriterInitError::Runtime(e.to_string()))?;

                        let footer_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                            &engine_state.crypto_manager,
                            validator.contract.name.as_str(),
                            &valid_purpose,
                            "__footer__",
                            &user_hash,
                            KeyMaterialFormat::Holonomy,
                            footer_key_id.as_deref(),
                            Some(&target_clone),
                        )
                        .await
                        .map_err(|e| WriterInitError::Runtime(e.to_string()))?;

                        let mut column_deks = HashMap::new();
                        let mut wrapped_column_deks = HashMap::new();
                        let mut column_master_key_ids = HashMap::new();
                        for col in columns_to_encrypt {
                            let tags = tags_for_column(&validator.contract, &col);
                            let col_key_id = PolicyManager::resolve_column_key_id(
                                &merged_policy,
                                &col,
                                tags,
                                &engine_state.kms_key_aliases,
                                engine_state.default_kms_key_id.as_deref(),
                            )
                            .map_err(|e| WriterInitError::Runtime(e.to_string()))?;

                            let col_dek = PmeEncryptor::generate_or_get_dek_for_format_with_target(
                                &engine_state.crypto_manager,
                                validator.contract.name.as_str(),
                                &valid_purpose,
                                &col,
                                &user_hash,
                                KeyMaterialFormat::Holonomy,
                                col_key_id.as_deref(),
                                Some(&target_clone),
                            )
                            .await
                            .map_err(|e| WriterInitError::Runtime(e.to_string()))?;
                            column_deks.insert(col.clone(), col_dek.plaintext);
                            wrapped_column_deks.insert(col.clone(), col_dek.wrapped);
                            if let Some(kid) = col_key_id {
                                column_master_key_ids.insert(col, kid);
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
                        parquet::file::properties::WriterProperties::builder().set_writer_version(
                            parquet::file::properties::WriterVersion::PARQUET_2_0,
                        )
                    };

                    let mut kv_metadata = Vec::new();
                    for col in &validator.contract.columns {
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

                    if !kv_metadata.is_empty() {
                        props_builder = props_builder.set_key_value_metadata(Some(kv_metadata));
                    }

                    let props = props_builder.build();
                    let (channel_writer, result_rx) =
                        ChannelWriter::spawn(batch_for_init.schema(), Some(props));

                    Ok(WriterState {
                        channel_writer,
                        result_rx,
                        validator,
                        target_key,
                        file_signature: target_clone,
                        uploader,
                        user_hash,
                        trust_level: user_ctx.trust_level,
                        purpose: valid_purpose,
                    })
                })
            });

            match state_result {
                Ok(state) => self.state = Some(state),
                Err(err) => {
                    self.aborted = true;
                    return Err(err.into());
                }
            }
        } else {
            let lint_errors = self.state.as_ref().unwrap().validator.validate(&batch);
            if !lint_errors.is_empty() {
                if let Some(state) = self.state.take() {
                    state.channel_writer.abort();
                }
                self.aborted = true;
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "LintFailed: {:?}",
                    lint_errors
                )));
            }
        }

        let state = self.state.as_mut().unwrap();
        let channel_writer = &mut state.channel_writer;

        let res = py.detach(move || {
            let rt = get_runtime();
            rt.block_on(async { channel_writer.send(batch).await.map_err(|e| e.to_string()) })
        });

        if let Err(err) = res {
            if let Some(state) = self.state.take() {
                state.channel_writer.abort();
            }
            self.aborted = true;
            return Err(pyo3::exceptions::PyRuntimeError::new_err(err));
        }

        Ok(())
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        if exc_type.is_some() || self.aborted {
            // Mark aborted so background serializer suppresses harmless receiver-dropped warning.
            if let Some(state) = self.state.take() {
                state.channel_writer.abort();
            }
            self.aborted = true;
            return Ok(());
        }

        if let Some(state) = self.state.take() {
            let engine_state =
                get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            py.detach(move || {
                let rt = get_runtime();
                rt.block_on(async move {
                    state.channel_writer.close().await.map_err(|_| {
                        pyo3::exceptions::PyRuntimeError::new_err("Failed to close channel writer")
                    })?;

                    let buffer = state
                        .result_rx
                        .await
                        .map_err(|_| {
                            pyo3::exceptions::PyRuntimeError::new_err(
                                "Failed to receive serialized data",
                            )
                        })?
                        .map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "Serialization failed: {}",
                                e
                            ))
                        })?;

                    let (tx, rx) = tokio::sync::mpsc::channel(2);
                    tx.send(StreamItem::Data(buffer)).await.map_err(|e| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "Upload channel closed: {}",
                            e
                        ))
                    })?;
                    tx.send(StreamItem::Success).await.map_err(|e| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "Upload channel closed: {}",
                            e
                        ))
                    })?;

                    state
                        .uploader
                        .upload_stream(&state.target_key, rx)
                        .await
                        .map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "Upload failed: {:?}",
                                e
                            ))
                        })?;

                    use holonomy_core::audit::ring_buffer::{Action, AuditEvent};
                    let event = AuditEvent {
                        timestamp: chrono::Utc::now(),
                        user_hash: state.user_hash,
                        trust_level: state.trust_level,
                        file_signature: state.file_signature,
                        accessed_columns: None,
                        business_purpose: state.purpose,
                        action: Action::Write,
                    };
                    engine_state.audit_buffer.push(event);

                    Ok::<(), PyErr>(())
                })
            })?;
        }
        Ok(())
    }
}

pub(crate) struct LocalFileUploader {
    pub(crate) target_path: PathBuf,
}

#[async_trait::async_trait]
impl StorageUploader for LocalFileUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use tokio::io::AsyncWriteExt;

        let dest = &self.target_path;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let unique_id = LOCAL_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = PathBuf::from(format!(
            "{}.{}.{}.holonomy_tmp",
            dest.display(),
            std::process::id(),
            unique_id
        ));

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await?;
        let mut completed = false;

        let write_result: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
            while let Some(item) = rx.recv().await {
                match item {
                    StreamItem::Data(chunk) => file.write_all(&chunk).await?,
                    StreamItem::Success => {
                        completed = true;
                        break;
                    }
                }
            }
            if !completed {
                return Err("Local upload aborted before StreamItem::Success".into());
            }
            file.flush().await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;

        drop(file);
        if let Err(err) = write_result {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err);
        }

        tokio::fs::rename(&tmp_path, dest).await?;
        Ok(())
    }
}
