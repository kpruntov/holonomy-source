// @trace TASK-119
use arrow::pyarrow::PyArrowType;
use arrow::record_batch::RecordBatch;
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::ingestion::local_file_provider::file_uri_to_local_path;
use holonomy_core::manager::write_orchestrator::{
    StreamingWriteSession, WriteError, WriteOrchestrator,
};
use holonomy_core::runtime::{get_engine_state, resolve_caller_context};
use pyo3::prelude::*;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{build_uploader, get_runtime, is_file_uri};

static LOCAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn map_write_error(err: WriteError) -> PyErr {
    match err {
        WriteError::MissingPurpose => pyo3::exceptions::PyValueError::new_err("MissingPurpose"),
        WriteError::MissingContract => pyo3::exceptions::PyValueError::new_err("MissingContract"),
        WriteError::InvalidContract(msg) => {
            pyo3::exceptions::PyValueError::new_err(format!("InvalidContract: {}", msg))
        }
        WriteError::LintFailed(errors) => {
            pyo3::exceptions::PyValueError::new_err(format!("LintFailed: {:?}", errors))
        }
        other => pyo3::exceptions::PyRuntimeError::new_err(other.to_string()),
    }
}

#[pyclass]
pub struct Writer {
    target: String,
    user_context: Option<String>,
    purpose: Option<String>,
    contract_json: Option<String>,
    session: Option<StreamingWriteSession>,
    aborted: bool,
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(session.abort());
            } else {
                let rt = get_runtime();
                rt.block_on(session.abort());
            }
        }
    }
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
            session: None,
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

        if self.session.is_none() {
            let engine_state =
                get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            let rt = get_runtime();
            let config = holonomy_core::config::resolver::get_config();
            let target_clone = self.target.clone();
            let user_ctx_opt = self.user_context.clone();
            let purpose_opt = self.purpose.clone();
            let explicit_contract = self.contract_json.clone();

            let init_result: Result<StreamingWriteSession, PyErr> = py.detach(move || {
                rt.block_on(async move {
                    let user_ctx = resolve_caller_context(
                        user_ctx_opt.as_deref(),
                        Some(&target_clone),
                        config,
                    )
                    .await
                    .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

                    let (uploader, target_key) = build_uploader(&target_clone, config)
                        .await
                        .map_err(pyo3::exceptions::PyValueError::new_err)?;

                    let orchestrator = WriteOrchestrator::from_engine_state(engine_state, uploader);
                    orchestrator
                        .open_streaming_write(
                            &batch,
                            &target_clone,
                            &target_key,
                            purpose_opt.as_deref(),
                            &user_ctx,
                            explicit_contract.as_deref(),
                        )
                        .await
                        .map_err(map_write_error)
                })
            });

            match init_result {
                Ok(session) => self.session = Some(session),
                Err(err) => {
                    self.aborted = true;
                    return Err(err);
                }
            }
            return Ok(());
        }

        let mut session = self.session.take().unwrap();
        let res = py.detach(move || {
            let rt = get_runtime();
            rt.block_on(async move {
                match session.write_batch(batch).await {
                    Ok(()) => Ok(session),
                    Err(e) => Err(map_write_error(e)),
                }
            })
        });

        match res {
            Ok(session) => {
                self.session = Some(session);
                Ok(())
            }
            Err(err) => {
                self.aborted = true;
                Err(err)
            }
        }
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        if exc_type.is_some() || self.aborted {
            self.aborted = true;
            if let Some(session) = self.session.take() {
                py.detach(move || {
                    let rt = get_runtime();
                    rt.block_on(async move {
                        session.abort().await;
                    });
                });
            }
            return Ok(());
        }

        if let Some(session) = self.session.take() {
            // Lock out reuse regardless of whether close() succeeds or fails.
            self.aborted = true;
            py.detach(move || {
                let rt = get_runtime();
                rt.block_on(async move { session.close().await.map_err(map_write_error) })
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
        key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use tokio::io::AsyncWriteExt;

        // Require a `file://` URI whenever `key` is non-empty so sibling sidecar uploads
        // (`_holonomy_keys.json`) never silently overwrite `self.target_path`.
        let dest = if key.trim().is_empty() {
            self.target_path.clone()
        } else if is_file_uri(key) {
            file_uri_to_local_path(key)?
        } else {
            return Err(format!(
                "LocalFileUploader requires a file:// URI key, got '{}'",
                key
            )
            .into());
        };
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let unique_id = LOCAL_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = OsString::from(dest.as_os_str());
        tmp_os.push(format!(
            ".{}.{}.holonomy_tmp",
            std::process::id(),
            unique_id
        ));
        let tmp_path = PathBuf::from(tmp_os);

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

        if let Err(err) = tokio::fs::rename(&tmp_path, &dest).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err.into());
        }
        Ok(())
    }
}
