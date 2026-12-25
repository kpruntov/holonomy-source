use arrow::array::RecordBatchReader;
use arrow::ffi_stream::ArrowArrayStreamReader;
use arrow::pyarrow::PyArrowType;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::{S3MultipartUploader, StorageUploader, StreamItem};
use holonomy_core::ingestion::local_file_provider::file_uri_to_local_path;
use holonomy_core::ingestion::s3_client::{
    DisabledIngestionProvider, IngestionProvider, Predicate, S3Client, VendedStorageCredentials,
    validate_http_endpoint_url,
};
use holonomy_core::linter::validator::Validator;
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::table::scan_task::{IcebergScanPlan, IcebergScanTask, IcebergTableWriteRequest};
use pyo3::prelude::*;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_UPLOAD_COUNTER: AtomicU64 = AtomicU64::new(0);

fn scrub_string(s: &mut String) {
    // SAFETY: We overwrite every byte of the String's backing buffer with 0
    // using volatile writes and a compiler fence so the wipe is not elided.
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::fence(Ordering::SeqCst);
    s.clear();
}

#[derive(serde::Deserialize)]
struct VendedCredsInput {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    region: Option<String>,
}

impl Drop for VendedCredsInput {
    fn drop(&mut self) {
        scrub_string(&mut self.access_key_id);
        scrub_string(&mut self.secret_access_key);
        if let Some(ref mut tok) = self.session_token {
            scrub_string(tok);
        }
    }
}

fn parse_vended_credentials(
    vended_json: Option<String>,
) -> PyResult<Option<VendedStorageCredentials>> {
    let Some(raw) = vended_json else {
        return Ok(None);
    };
    let parsed: VendedCredsInput = serde_json::from_str(&raw).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("Invalid vended_credentials_json: {}", e))
    })?;
    if parsed.access_key_id.trim().is_empty() || parsed.secret_access_key.trim().is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Vended storage credentials require non-empty access_key_id and secret_access_key",
        ));
    }
    let validated_endpoint = match parsed.endpoint {
        Some(ref ep) => {
            let trimmed = ep.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(
                    validate_http_endpoint_url(trimmed)
                        .map_err(pyo3::exceptions::PyValueError::new_err)?,
                )
            }
        }
        None => None,
    };
    Ok(Some(VendedStorageCredentials {
        access_key_id: parsed.access_key_id.clone(),
        secret_access_key: parsed.secret_access_key.clone(),
        session_token: parsed
            .session_token
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .cloned(),
        endpoint: validated_endpoint,
        region: parsed
            .region
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .cloned(),
    }))
}

fn validate_optional_endpoint(ep: Option<String>) -> PyResult<Option<String>> {
    match ep {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                validate_http_endpoint_url(trimmed)
                    .map(Some)
                    .map_err(pyo3::exceptions::PyValueError::new_err)
            }
        }
        None => Ok(None),
    }
}

fn classify_iceberg_uri_is_local(uri: &str) -> PyResult<bool> {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file://") {
        return Ok(true);
    }
    if lower.starts_with("s3://") || lower.starts_with("s3a://") || lower.starts_with("r2://") {
        return Ok(false);
    }
    Err(pyo3::exceptions::PyValueError::new_err(format!(
        "Unsupported Iceberg storage URI scheme in '{}': expected file://, s3://, s3a://, or r2://",
        trimmed
    )))
}

fn canonicalize_with_missing_tail(path: &Path) -> PyResult<PathBuf> {
    let mut existing = path;
    let mut tail = Vec::new();
    while existing.symlink_metadata().is_err() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            existing = Path::new(".");
            break;
        }
        existing = parent;
    }
    let mut resolved = std::fs::canonicalize(existing).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "Failed to canonicalize local path '{}': {}",
            path.display(),
            e
        ))
    })?;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn validate_and_decode_local_path(uri: &str, allowed_root: Option<&Path>) -> PyResult<PathBuf> {
    let decoded = file_uri_to_local_path(uri).map_err(pyo3::exceptions::PyValueError::new_err)?;
    if decoded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "Local file:// URI '{}' must not contain '..' path traversal components",
            uri
        )));
    }
    if let Some(root) = allowed_root {
        let canon_root = canonicalize_with_missing_tail(root)?;
        let canon_target = canonicalize_with_missing_tail(&decoded)?;
        if !canon_target.starts_with(&canon_root) {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "Target local path '{}' escapes table_location root '{}'",
                canon_target.display(),
                canon_root.display()
            )));
        }
        return Ok(canon_target);
    }
    Ok(decoded)
}

struct FailClosedFallbackUploader;

#[async_trait::async_trait]
impl StorageUploader for FailClosedFallbackUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        _rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("Ambient fallback S3 uploader disabled when vended credentials are active".into())
    }
}

fn parse_key_material_format(format_str: Option<&str>) -> PyResult<KeyMaterialFormat> {
    match format_str.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(KeyMaterialFormat::Pkmt1),
        Some(v) if v.eq_ignore_ascii_case("pkmt1") => Ok(KeyMaterialFormat::Pkmt1),
        Some(v) if v.eq_ignore_ascii_case("holonomy") => Ok(KeyMaterialFormat::Holonomy),
        Some(other) => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "Unsupported key_material_format '{}': expected 'pkmt1' or 'holonomy'",
            other
        ))),
    }
}

struct LocalAtomicFileUploader {
    target_path: PathBuf,
}

#[async_trait::async_trait]
impl StorageUploader for LocalAtomicFileUploader {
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
        let unique_id = TMP_UPLOAD_COUNTER.fetch_add(1, Ordering::Relaxed);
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

/// Executes a catalog-planned Merge-on-Read Apache Iceberg scan from serialized `pyiceberg`
/// `FileScanTask` metadata and returns a governed `pyarrow.RecordBatchReader`.
#[pyfunction]
#[pyo3(signature = (
    table_identifier,
    table_location,
    table_schema,
    tasks_json,
    user_context=None,
    columns_to_read=None,
    purpose=None,
    filters_json=None,
    contract_json=None,
    assumed_role=None,
    vended_credentials_json=None,
    storage_endpoint=None,
    storage_region=None,
    caller_filter_columns=None
))]
#[allow(clippy::too_many_arguments)]
pub fn iceberg_scan_planned(
    py: Python<'_>,
    table_identifier: String,
    table_location: String,
    table_schema: PyArrowType<arrow::datatypes::Schema>,
    tasks_json: String,
    user_context: Option<String>,
    columns_to_read: Option<Vec<String>>,
    purpose: Option<String>,
    filters_json: Option<String>,
    contract_json: Option<String>,
    assumed_role: Option<String>,
    vended_credentials_json: Option<String>,
    storage_endpoint: Option<String>,
    storage_region: Option<String>,
    caller_filter_columns: Option<Vec<String>>,
) -> PyResult<PyArrowType<Box<dyn RecordBatchReader + Send>>> {
    let config = holonomy_core::config::resolver::get_config();

    let tasks: Vec<IcebergScanTask> = serde_json::from_str(&tasks_json).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("Invalid tasks_json: {}", e))
    })?;
    let vended_credentials = parse_vended_credentials(vended_credentials_json)?;
    let validated_storage_endpoint = validate_optional_endpoint(storage_endpoint)?;
    let cleaned_storage_region = storage_region.filter(|s| !s.trim().is_empty());
    let predicates: Vec<Predicate> = if let Some(json) = filters_json {
        serde_json::from_str(&json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Failed to parse filters_json: {}", e))
        })?
    } else {
        Vec::new()
    };

    let table_is_local = classify_iceberg_uri_is_local(&table_location)?;
    let table_root_path = if table_is_local {
        Some(validate_and_decode_local_path(&table_location, None)?)
    } else {
        None
    };

    for task in &tasks {
        if classify_iceberg_uri_is_local(&task.data_file_path)? != table_is_local {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Cannot mix local file:// and remote Iceberg task paths with table_location",
            ));
        }
        if let Some(root) = table_root_path.as_deref() {
            validate_and_decode_local_path(&task.data_file_path, Some(root))?;
        }
        for df in &task.delete_files {
            if classify_iceberg_uri_is_local(&df.path)? != table_is_local {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "Cannot mix local file:// and remote delete file paths with table_location",
                ));
            }
            if let Some(root) = table_root_path.as_deref() {
                validate_and_decode_local_path(&df.path, Some(root))?;
            }
        }
    }

    if table_is_local && vended_credentials.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Vended S3 credentials cannot be used with local file:// Iceberg paths",
        ));
    }

    let rt = crate::get_runtime();
    let state = holonomy_core::runtime::get_engine_state()
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

    let plan = IcebergScanPlan {
        table_identifier,
        table_location,
        table_schema: Arc::new(table_schema.0),
        tasks,
        vended_credentials,
        projected_columns: columns_to_read,
        predicates,
        caller_filter_columns: caller_filter_columns.unwrap_or_default(),
    };

    let has_vended = plan.vended_credentials.is_some();

    let result = py.detach(|| {
        rt.block_on(async {
            let user_ctx = holonomy_core::runtime::resolve_caller_context(
                user_context.as_deref(),
                Some(&plan.table_location),
                config,
            )
            .await?;

            let effective_endpoint = state
                .storage_endpoint
                .clone()
                .or_else(|| validated_storage_endpoint.clone());

            let fallback_storage: Arc<dyn IngestionProvider> = if table_is_local {
                Arc::new(holonomy_core::ingestion::local_file_provider::LocalFileProvider)
            } else if has_vended {
                Arc::new(DisabledIngestionProvider)
            } else {
                let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
                if let Some(ep) = effective_endpoint.as_deref() {
                    loader = loader.endpoint_url(ep);
                }
                if let Some(reg) = cleaned_storage_region.as_deref().or({
                    if config.storage.region.is_empty() {
                        None
                    } else {
                        Some(config.storage.region.as_str())
                    }
                }) {
                    loader = loader.region(aws_config::Region::new(reg.to_string()));
                }
                let aws_config = loader.load().await;
                Arc::new(S3Client::new(Some(aws_config)))
            };

            let orchestrator = ScanOrchestrator::new(
                state.audit_buffer.clone(),
                fallback_storage,
                state.crypto_manager.clone(),
                state.policy_manager.clone(),
                state.governance_manager.clone(),
            )
            .with_storage_endpoint(effective_endpoint);

            orchestrator
                .scan_iceberg_table(
                    plan,
                    purpose.as_deref(),
                    &user_ctx,
                    contract_json.as_deref(),
                    assumed_role.as_deref(),
                    None,
                )
                .await
        })
    });

    match result {
        Ok(stream) => Ok(PyArrowType(stream)),
        Err(err_msg) => Err(pyo3::exceptions::PyRuntimeError::new_err(err_msg)),
    }
}

/// Pre-flight check ensuring no Iceberg partition source column is policy-encrypted.
/// Performs zero KMS calls and zero storage writes.
#[pyfunction]
#[pyo3(signature = (table_identifier, table_location, partition_source_columns, contract_json=None))]
pub fn iceberg_validate_partition_columns(
    py: Python<'_>,
    table_identifier: String,
    table_location: String,
    partition_source_columns: Vec<String>,
    contract_json: Option<String>,
) -> PyResult<()> {
    if partition_source_columns.is_empty() {
        return Ok(());
    }
    let state = holonomy_core::runtime::get_engine_state()
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

    let res: Result<(), PyErr> = py.detach(move || {
        let contract_str = if let Some(canonical) = state
            .governance_manager
            .resolve_table_contract(&table_identifier, Some(&table_location))
        {
            canonical
        } else if let Some(explicit) = contract_json {
            explicit
        } else if let Ok(local_file) = std::fs::read_to_string(".holonomy_contract.json") {
            local_file
        } else {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Missing data contract. A valid contract must be provided via GovernanceManager, a local .holonomy_contract.json file, or explicitly passed.",
            ));
        };

        let validator = Validator::from_json(&contract_str).map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("Invalid contract: {}", e))
        })?;

        let (merged_policy, _mode) = state
            .policy_manager
            .resolve_table_scoped_policy(&table_location, Some(&table_identifier))
            .map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Policy resolution failed: {}",
                    e
                ))
            })?;

        let encrypted_cols = state
            .policy_manager
            .resolve_columns_to_encrypt(&validator.contract, &merged_policy);

        for col in &partition_source_columns {
            let root = col.split('.').next().unwrap_or(col.as_str());
            if encrypted_cols
                .iter()
                .any(|enc| enc.eq_ignore_ascii_case(col) || enc.eq_ignore_ascii_case(root))
            {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "Partition source column '{}' is policy-encrypted; refusing partitioned Iceberg write because partition values are exposed in Iceberg metadata and storage paths",
                    col
                )));
            }
        }
        Ok(())
    });
    res
}

/// Validates, embeds `PARQUET:field_id` metadata, encrypts, and uploads a single Parquet data
/// file from a streaming `RecordBatchReader` for an Apache Iceberg table commit,
/// returning serialized `WrittenTableDataFile` JSON.
#[pyfunction]
#[pyo3(signature = (
    batch_reader,
    table_identifier,
    table_location,
    target_file_uri,
    field_id_map_json,
    user_context=None,
    purpose=None,
    contract_json=None,
    key_material_format=None,
    master_key_id=None,
    vended_credentials_json=None,
    storage_endpoint=None,
    storage_region=None
))]
#[allow(clippy::too_many_arguments)]
pub fn iceberg_write_data_file(
    py: Python<'_>,
    batch_reader: PyArrowType<ArrowArrayStreamReader>,
    table_identifier: String,
    table_location: String,
    target_file_uri: String,
    field_id_map_json: String,
    user_context: Option<String>,
    purpose: Option<String>,
    contract_json: Option<String>,
    key_material_format: Option<String>,
    master_key_id: Option<String>,
    vended_credentials_json: Option<String>,
    storage_endpoint: Option<String>,
    storage_region: Option<String>,
) -> PyResult<String> {
    let config = holonomy_core::config::resolver::get_config();
    let field_id_map: HashMap<String, i32> =
        serde_json::from_str(&field_id_map_json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid field_id_map_json: {}", e))
        })?;
    let key_format = parse_key_material_format(key_material_format.as_deref())?;
    let vended_credentials = parse_vended_credentials(vended_credentials_json)?;
    let validated_storage_endpoint = validate_optional_endpoint(storage_endpoint)?;
    let cleaned_storage_region = storage_region.filter(|s| !s.trim().is_empty());

    let table_is_local = classify_iceberg_uri_is_local(&table_location)?;
    let target_is_local = classify_iceberg_uri_is_local(&target_file_uri)?;
    if table_is_local != target_is_local {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "target_file_uri scheme does not match table_location local/remote scheme",
        ));
    }

    let decoded_local_target = if target_is_local {
        let root_path = validate_and_decode_local_path(&table_location, None)?;
        Some(validate_and_decode_local_path(
            &target_file_uri,
            Some(&root_path),
        )?)
    } else {
        None
    };

    if target_is_local && vended_credentials.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Vended S3 credentials cannot be used with local file:// target_file_uri",
        ));
    }

    let effective_master_key_id = master_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let cfg_kid = config.kms.key_id.trim();
            if cfg_kid.is_empty() {
                None
            } else {
                Some(cfg_kid.to_string())
            }
        });

    let rt = crate::get_runtime();
    let state = holonomy_core::runtime::get_engine_state()
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let reader_inner: Box<dyn RecordBatchReader + Send> = Box::new(batch_reader.0);
    let has_vended = vended_credentials.is_some();

    let result = py.detach(|| {
        rt.block_on(async move {
            let user_ctx = holonomy_core::runtime::resolve_caller_context(
                user_context.as_deref(),
                Some(&target_file_uri),
                config,
            )
            .await?;

            let effective_endpoint = state
                .storage_endpoint
                .clone()
                .or_else(|| validated_storage_endpoint.clone());

            let uploader: Arc<dyn StorageUploader> = if let Some(local_path) = decoded_local_target
            {
                Arc::new(LocalAtomicFileUploader {
                    target_path: local_path,
                })
            } else if has_vended {
                Arc::new(FailClosedFallbackUploader)
            } else {
                let storage_region = cleaned_storage_region.or_else(|| {
                    if config.storage.region.is_empty() {
                        None
                    } else {
                        Some(config.storage.region.clone())
                    }
                });
                let (bucket, _key, endpoint) =
                    crate::parse_target(&target_file_uri, effective_endpoint.clone())?;
                Arc::new(
                    S3MultipartUploader::new(bucket, endpoint, storage_region, None, None).await,
                )
            };

            let orchestrator = WriteOrchestrator::from_engine_state(state, uploader)
                .with_runtime_config(
                    state.default_kms_key_id.clone(),
                    state.kms_key_aliases.clone(),
                    state.is_mock_kms(),
                    state.is_mock_auth(),
                    effective_endpoint,
                );

            let request = IcebergTableWriteRequest {
                table_identifier,
                table_location,
                target_file_uri,
                field_id_map,
                key_material_format: key_format,
                master_key_id: effective_master_key_id,
                vended_credentials,
            };

            let written = orchestrator
                .write_table_data_file_stream(
                    reader_inner,
                    &request,
                    purpose.as_deref(),
                    &user_ctx,
                    contract_json.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;

            serde_json::to_string(&written).map_err(|e| e.to_string())
        })
    });

    match result {
        Ok(json) => Ok(json),
        Err(err_msg) => Err(pyo3::exceptions::PyRuntimeError::new_err(err_msg)),
    }
}
