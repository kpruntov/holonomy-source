use arrow::array::RecordBatchReader;
use arrow::pyarrow::PyArrowType;
use arrow::record_batch::RecordBatch;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::{S3MultipartUploader, StorageUploader, StreamItem};
use holonomy_core::ingestion::s3_client::{
    IngestionProvider, Predicate, S3Client, VendedStorageCredentials,
};
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::table::scan_task::{IcebergScanPlan, IcebergScanTask, IcebergTableWriteRequest};
use pyo3::prelude::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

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
    Ok(Some(VendedStorageCredentials {
        access_key_id: parsed.access_key_id,
        secret_access_key: parsed.secret_access_key,
        session_token: parsed.session_token.filter(|s| !s.trim().is_empty()),
        endpoint: parsed.endpoint.filter(|s| !s.trim().is_empty()),
        region: parsed.region.filter(|s| !s.trim().is_empty()),
    }))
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
    target_path: String,
}

#[async_trait::async_trait]
impl StorageUploader for LocalAtomicFileUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use tokio::io::AsyncWriteExt;

        let dest = PathBuf::from(&self.target_path);
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_path = PathBuf::from(format!("{}.holonomy_tmp", self.target_path));

        let mut file = tokio::fs::File::create(&tmp_path).await?;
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
            Ok(())
        }
        .await;

        drop(file);
        if let Err(err) = write_result {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err);
        }

        tokio::fs::rename(&tmp_path, &dest).await?;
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
    vended_credentials_json=None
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
) -> PyResult<PyArrowType<Box<dyn RecordBatchReader + Send>>> {
    let user_ctx_str = user_context.ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err("MissingIdentityError: user_context is required")
    })?;

    let tasks: Vec<IcebergScanTask> = serde_json::from_str(&tasks_json).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("Invalid tasks_json: {}", e))
    })?;
    let vended_credentials = parse_vended_credentials(vended_credentials_json)?;
    let predicates: Vec<Predicate> = if let Some(json) = filters_json {
        serde_json::from_str(&json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Failed to parse filters_json: {}", e))
        })?
    } else {
        Vec::new()
    };

    let mut all_paths: Vec<&str> = Vec::new();
    for task in &tasks {
        all_paths.push(&task.data_file_path);
        for df in &task.delete_files {
            all_paths.push(&df.path);
        }
    }

    let (all_local, any_local) = if all_paths.is_empty() {
        let is_local = table_location.starts_with("file://");
        (is_local, is_local)
    } else {
        (
            all_paths.iter().all(|p| p.starts_with("file://")),
            all_paths.iter().any(|p| p.starts_with("file://")),
        )
    };
    if any_local && !all_local {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Cannot mix local file:// and remote Iceberg task paths in a single scan",
        ));
    }
    if all_local && vended_credentials.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Vended S3 credentials cannot be used with local file:// Iceberg paths",
        ));
    }

    let config = holonomy_core::config::resolver::get_config();
    let rt = crate::get_runtime();
    let state = crate::get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

    let plan = IcebergScanPlan {
        table_identifier,
        table_location,
        table_schema: Arc::new(table_schema.0),
        tasks,
        vended_credentials,
        projected_columns: columns_to_read,
        predicates,
    };

    let result = py.detach(|| {
        rt.block_on(async {
            let user_ctx = crate::parse_user_context(&user_ctx_str, config).await?;

            let fallback_storage: Arc<dyn IngestionProvider> = if all_local {
                Arc::new(holonomy_core::ingestion::local_file_provider::LocalFileProvider)
            } else {
                let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
                if !config.storage.endpoint.is_empty() {
                    loader = loader.endpoint_url(&config.storage.endpoint);
                }
                if !config.storage.region.is_empty() {
                    loader = loader.region(aws_config::Region::new(config.storage.region.clone()));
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
            );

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

/// Validates, embeds `PARQUET:field_id` metadata, encrypts, and uploads a single Parquet data
/// file for an Apache Iceberg table commit, returning serialized `WrittenTableDataFile` JSON.
#[pyfunction]
#[pyo3(signature = (
    batch,
    table_identifier,
    table_location,
    target_file_uri,
    field_id_map_json,
    user_context=None,
    purpose=None,
    contract_json=None,
    key_material_format=None,
    master_key_id=None,
    vended_credentials_json=None
))]
#[allow(clippy::too_many_arguments)]
pub fn iceberg_write_data_file(
    py: Python<'_>,
    batch: PyArrowType<RecordBatch>,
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
) -> PyResult<String> {
    let user_ctx_str = user_context.ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err("MissingIdentityError: user_context is required")
    })?;
    let field_id_map: HashMap<String, i32> =
        serde_json::from_str(&field_id_map_json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid field_id_map_json: {}", e))
        })?;
    let key_format = parse_key_material_format(key_material_format.as_deref())?;
    let vended_credentials = parse_vended_credentials(vended_credentials_json)?;

    let is_local = target_file_uri.starts_with("file://");
    if is_local && vended_credentials.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Vended S3 credentials cannot be used with local file:// target_file_uri",
        ));
    }

    let config = holonomy_core::config::resolver::get_config();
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
    let state = crate::get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let batch_inner = batch.0;

    let result = py.detach(|| {
        rt.block_on(async move {
            let uploader: Arc<dyn StorageUploader> = if is_local {
                Arc::new(LocalAtomicFileUploader {
                    target_path: target_file_uri.trim_start_matches("file://").to_string(),
                })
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
                let (bucket, _key, endpoint) =
                    crate::parse_target(&target_file_uri, storage_endpoint);
                Arc::new(
                    S3MultipartUploader::new(bucket, endpoint, storage_region, None, None).await,
                )
            };

            let orchestrator = WriteOrchestrator::new(
                state.audit_buffer.clone(),
                state.crypto_manager.clone(),
                uploader,
                state.governance_manager.clone(),
                state.policy_manager.clone(),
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
                .write_table_data_file(
                    &batch_inner,
                    &request,
                    purpose.as_deref(),
                    &user_ctx_str,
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
