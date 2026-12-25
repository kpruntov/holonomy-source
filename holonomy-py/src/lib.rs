// @trace TASK-119
// @trace TASK-083
// @trace TASK-129
// @trace TASK-078
// @trace TASK-006
// @trace TASK-067
// @trace TASK-066
// @trace TASK-029
// @trace TASK-030
// @trace TASK-014
// @trace TASK-075
// @trace TASK-077
// @trace TASK-089
// @trace TASK-093
// @trace TASK-142
// @trace TASK-095
// Python SDK bridge for Holonomy
use arrow::array::RecordBatchReader;
use arrow::pyarrow::PyArrowType;
use arrow::record_batch::RecordBatch;
use holonomy_core::config::resolver::{
    get_config, get_config_debug_json, init_overrides_with_options,
};
use holonomy_core::config::{
    AuthConfig, Configuration, FallbackKmsConfig, KmsConfig, PolicyConfig, StorageConfig,
    TelemetryConfig,
};
use holonomy_core::crypto::pme_encrypt::S3MultipartUploader;
use holonomy_core::ingestion::local_file_provider::{LocalFileProvider, file_uri_to_local_path};
use holonomy_core::ingestion::s3_client::S3Client;
use holonomy_core::manager::read_orchestrator::ReadOrchestrator;
use holonomy_core::manager::scan_orchestrator::ScanOrchestrator;
use holonomy_core::manager::write_orchestrator::WriteOrchestrator;
use holonomy_core::runtime::{flush_active_audit_sink, get_engine_state, resolve_caller_context};
use pyo3::prelude::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::OnceLock;
use tokio::runtime::Runtime;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
pub(crate) fn get_runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| Runtime::new().expect("Failed to create Tokio runtime"))
}

pub(crate) fn is_file_uri(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 7 && t[..7].eq_ignore_ascii_case("file://")
}

fn parse_fallback_providers(
    raw: Option<Vec<HashMap<String, String>>>,
) -> PyResult<Option<Vec<FallbackKmsConfig>>> {
    const ALLOWED_KEYS: &[&str] = &[
        "provider",
        "key_id",
        "key_file",
        "key_dir",
        "endpoint",
        "region",
        "token_file_path",
        "credential",
    ];
    let Some(entries) = raw else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        for key in entry.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "Unknown key '{}' in kms_fallback_providers entry; allowed keys: {:?}",
                    key, ALLOWED_KEYS
                )));
            }
        }
        let provider = entry
            .get("provider")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(
                    "Each entry in kms_fallback_providers must include a non-empty 'provider' key",
                )
            })?;
        let opt_field = |k: &str| {
            entry
                .get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        out.push(FallbackKmsConfig {
            provider,
            key_id: opt_field("key_id"),
            key_file: opt_field("key_file"),
            key_dir: opt_field("key_dir"),
            endpoint: opt_field("endpoint"),
            region: opt_field("region"),
            token_file_path: opt_field("token_file_path"),
            credential: opt_field("credential"),
        });
    }
    Ok(Some(out))
}

/// Initialize the configuration engine with programmatic overrides.
#[pyfunction]
#[pyo3(signature = (
    kms_provider=None,
    kms_endpoint=None,
    kms_key_id=None,
    kms_region=None,
    kms_token_file_path=None,
    kms_credential=None,
    policy_bucket=None,
    policy_cache_ttl_secs=None,
    cache_ttl_hours=None,
    hash_salt=None,
    public_key=None,
    identity_provider=None,
    jwks_url=None,
    audience=None,
    issuer=None,
    client_id=None,
    telemetry_endpoint=None,
    telemetry_token=None,
    client_secret=None,
    auth_scope=None,
    kms_key_file=None,
    kms_key_dir=None,
    dek_cache_ttl_secs=None,
    kms_key_aliases=None,
    kms_fallback_providers=None,
    allow_unsigned_local=None,
    auth_public_key=None,
    credential_file=None,
    storage_endpoint=None,
    storage_region=None,
    ignore_config_files=None
))]
#[allow(clippy::too_many_arguments)]
fn init(
    kms_provider: Option<String>,
    kms_endpoint: Option<String>,
    kms_key_id: Option<String>,
    kms_region: Option<String>,
    kms_token_file_path: Option<String>,
    kms_credential: Option<String>,
    policy_bucket: Option<String>,
    policy_cache_ttl_secs: Option<u64>,
    cache_ttl_hours: Option<u32>,
    hash_salt: Option<String>,
    public_key: Option<String>,
    identity_provider: Option<String>,
    jwks_url: Option<String>,
    audience: Option<String>,
    issuer: Option<String>,
    client_id: Option<String>,
    telemetry_endpoint: Option<String>,
    telemetry_token: Option<String>,
    client_secret: Option<String>,
    auth_scope: Option<String>,
    kms_key_file: Option<String>,
    kms_key_dir: Option<String>,
    dek_cache_ttl_secs: Option<u64>,
    kms_key_aliases: Option<HashMap<String, String>>,
    kms_fallback_providers: Option<Vec<HashMap<String, String>>>,
    allow_unsigned_local: Option<bool>,
    auth_public_key: Option<String>,
    credential_file: Option<String>,
    storage_endpoint: Option<String>,
    storage_region: Option<String>,
    ignore_config_files: Option<bool>,
) -> PyResult<()> {
    let parsed_fallbacks = parse_fallback_providers(kms_fallback_providers)?;

    let programmatic = Configuration {
        kms: if kms_provider.is_some()
            || kms_endpoint.is_some()
            || kms_key_id.is_some()
            || kms_region.is_some()
            || kms_token_file_path.is_some()
            || kms_credential.is_some()
            || kms_key_file.is_some()
            || kms_key_dir.is_some()
            || dek_cache_ttl_secs.is_some()
            || kms_key_aliases.is_some()
            || parsed_fallbacks.is_some()
        {
            Some(KmsConfig {
                provider: kms_provider,
                endpoint: kms_endpoint,
                key_id: kms_key_id,
                region: kms_region,
                token_file_path: kms_token_file_path,
                credential: kms_credential,
                key_file: kms_key_file,
                key_dir: kms_key_dir,
                dek_cache_ttl_secs,
                key_aliases: kms_key_aliases,
                fallback_providers: parsed_fallbacks,
            })
        } else {
            None
        },
        policy: if policy_bucket.is_some()
            || policy_cache_ttl_secs.is_some()
            || cache_ttl_hours.is_some()
            || hash_salt.is_some()
            || public_key.is_some()
            || allow_unsigned_local.is_some()
        {
            Some(PolicyConfig {
                central_bucket: policy_bucket,
                cache_ttl_secs: policy_cache_ttl_secs,
                cache_ttl_hours,
                hash_salt,
                public_key,
                allow_unsigned_local,
            })
        } else {
            None
        },
        storage: if storage_endpoint.is_some() || storage_region.is_some() {
            Some(StorageConfig {
                endpoint: storage_endpoint,
                region: storage_region,
            })
        } else {
            None
        },
        auth: if identity_provider.is_some()
            || jwks_url.is_some()
            || audience.is_some()
            || issuer.is_some()
            || client_id.is_some()
            || client_secret.is_some()
            || auth_scope.is_some()
            || auth_public_key.is_some()
            || credential_file.is_some()
        {
            Some(AuthConfig {
                provider: identity_provider,
                jwks_url,
                audience,
                issuer,
                client_id,
                credential_file,
                client_secret,
                scope: auth_scope,
                public_key: auth_public_key,
            })
        } else {
            None
        },
        telemetry: if telemetry_endpoint.is_some() || telemetry_token.is_some() {
            Some(TelemetryConfig {
                endpoint: telemetry_endpoint,
                auth_token: telemetry_token,
            })
        } else {
            None
        },
        license: None,
    };

    if init_overrides_with_options(programmatic, ignore_config_files.unwrap_or(false)).is_err() {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "Holonomy is already initialized for this process",
        ));
    }
    Ok(())
}

/// Returns a JSON string with non-secret resolved configuration values and winning-tier sources.
#[pyfunction]
fn _debug_config_json() -> String {
    get_config_debug_json()
}

/// Synchronously drains and flushes buffered audit events for local/stdout sinks.
#[pyfunction]
fn flush_audit() -> PyResult<usize> {
    flush_active_audit_sink().map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

/// Returns non-secret KMS call and read/write DEK cache counters for the active process.
#[pyfunction]
fn kms_stats() -> HashMap<&'static str, u64> {
    let snap = holonomy_core::runtime::get_kms_stats();
    HashMap::from([
        ("wrap_calls", snap.wrap_calls),
        ("unwrap_calls", snap.unwrap_calls),
        ("read_cache_hits", snap.read_cache_hits),
        ("read_cache_misses", snap.read_cache_misses),
        ("write_cache_hits", snap.write_cache_hits),
        ("write_cache_misses", snap.write_cache_misses),
    ])
}

/// Resets process-lifetime KMS call and read/write DEK cache counters.
#[pyfunction]
fn reset_kms_stats() {
    holonomy_core::runtime::reset_kms_stats();
}

/// Reads data implicitly using the globally resolved configuration.
#[pyfunction]
#[pyo3(signature = (target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None))]
#[allow(clippy::too_many_arguments)]
fn read(
    py: Python<'_>,
    target: String,
    user_context: Option<String>,
    columns_to_read: Option<Vec<String>>,
    purpose: Option<String>,
    filters_json: Option<String>,
    contract_json: Option<String>,
    assumed_role: Option<String>,
) -> PyResult<PyArrowType<arrow::array::ArrayData>> {
    let _ = filters_json; // intentionally unused for read
    let column_to_read = match columns_to_read {
        Some(mut cols) if cols.len() == 1 => cols.remove(0),
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Must specify exactly one column for read",
            ));
        }
    };

    let rt = get_runtime();
    let state = get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let config = get_config();

    let result = py.detach(|| {
        rt.block_on(async {
            let user_ctx =
                resolve_caller_context(user_context.as_deref(), Some(&target), config).await?;

            let s3_client: Arc<dyn holonomy_core::ingestion::s3_client::IngestionProvider> =
                if is_file_uri(&target) {
                    Arc::new(LocalFileProvider)
                } else {
                    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
                    if !config.storage.endpoint.is_empty() {
                        loader = loader.endpoint_url(&config.storage.endpoint);
                    }
                    if !config.storage.region.is_empty() {
                        loader =
                            loader.region(aws_config::Region::new(config.storage.region.clone()));
                    }
                    let aws_config = loader.load().await;
                    Arc::new(S3Client::new(Some(aws_config)))
                };

            let orchestrator = ReadOrchestrator::new(
                state.audit_buffer.clone(),
                s3_client,
                state.crypto_manager.clone(),
                state.policy_manager.clone(),
                state.governance_manager.clone(),
            )
            .with_storage_endpoint(state.storage_endpoint.clone());

            let array = orchestrator
                .read(
                    &target,
                    purpose.as_deref(),
                    &user_ctx,
                    &column_to_read,
                    contract_json.as_deref(),
                    assumed_role.as_deref(),
                    None,
                )
                .await
                .map_err(|e| e.to_string())?;

            Ok::<arrow::array::ArrayData, String>(array.to_data().clone())
        })
    });

    match result {
        Ok(data) => Ok(PyArrowType(data)),
        Err(err_msg) => Err(pyo3::exceptions::PyRuntimeError::new_err(err_msg)),
    }
}

#[derive(FromPyObject)]
enum TargetInput {
    Single(String),
    Multiple(Vec<String>),
}

/// Scans data lazily using the globally resolved configuration.
#[pyfunction]
#[pyo3(signature = (target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None))]
#[allow(clippy::too_many_arguments)]
fn scan(
    py: Python<'_>,
    target: TargetInput,
    user_context: Option<String>,
    columns_to_read: Option<Vec<String>>,
    purpose: Option<String>,
    filters_json: Option<String>,
    contract_json: Option<String>,
    assumed_role: Option<String>,
) -> PyResult<PyArrowType<Box<dyn RecordBatchReader + Send>>> {
    let targets: Vec<String> = match target {
        TargetInput::Single(s) => vec![s],
        TargetInput::Multiple(v) => v,
    };
    if targets.is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "targets list cannot be empty",
        ));
    }
    let all_local = targets.iter().all(|t| is_file_uri(t));
    let any_local = targets.iter().any(|t| is_file_uri(t));
    if any_local && !all_local {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Cannot mix local file:// and remote targets in a single scan",
        ));
    }

    let config = get_config();
    let rt = get_runtime();
    let state = get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

    let result = py.detach(|| {
        rt.block_on(async {
            let user_ctx = resolve_caller_context(
                user_context.as_deref(),
                targets.first().map(String::as_str),
                config,
            )
            .await?;
            let predicates = if let Some(json) = filters_json {
                serde_json::from_str::<Vec<holonomy_core::ingestion::s3_client::Predicate>>(&json)
                    .map_err(|e| format!("Failed to parse filters: {}", e))?
            } else {
                vec![]
            };

            let s3_client: Arc<dyn holonomy_core::ingestion::s3_client::IngestionProvider> =
                if all_local {
                    Arc::new(LocalFileProvider)
                } else {
                    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
                    if !config.storage.endpoint.is_empty() {
                        loader = loader.endpoint_url(&config.storage.endpoint);
                    }
                    if !config.storage.region.is_empty() {
                        loader =
                            loader.region(aws_config::Region::new(config.storage.region.clone()));
                    }
                    let aws_config = loader.load().await;
                    Arc::new(S3Client::new(Some(aws_config)))
                };

            let orchestrator = ScanOrchestrator::new(
                state.audit_buffer.clone(),
                s3_client,
                state.crypto_manager.clone(),
                state.policy_manager.clone(),
                state.governance_manager.clone(),
            )
            .with_storage_endpoint(state.storage_endpoint.clone());

            let reader = orchestrator
                .scan(
                    targets,
                    purpose.as_deref(),
                    &user_ctx,
                    columns_to_read,
                    &predicates,
                    contract_json.as_deref(),
                    None,
                    assumed_role.as_deref(),
                    None,
                )
                .await
                .map_err(|e| e.to_string())?;

            Ok::<Box<dyn RecordBatchReader + Send>, String>(reader)
        })
    });

    match result {
        Ok(stream) => Ok(PyArrowType(stream)),
        Err(err_msg) => Err(pyo3::exceptions::PyRuntimeError::new_err(err_msg)),
    }
}

/// Parses the target to extract bucket, key, and potential endpoint.
pub(crate) fn parse_target(
    target: &str,
    config_endpoint: Option<String>,
) -> Result<(String, String, Option<String>), String> {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let parts: Vec<&str> = trimmed.split('/').collect();
        if parts.len() >= 5 && !parts[3].is_empty() {
            let endpoint = format!("{}//{}", parts[0], parts[2]);
            let bucket = parts[3].to_string();
            let key = parts[4..].join("/");
            if !key.is_empty() {
                return Ok((bucket, key, Some(endpoint)));
            }
        }
        return Err(format!("Invalid HTTP object target URI '{}'", trimmed));
    }
    if lower.starts_with("s3://") || lower.starts_with("s3a://") || lower.starts_with("r2://") {
        let parts: Vec<&str> = trimmed.split('/').collect();
        if parts.len() >= 4 && !parts[2].is_empty() {
            let bucket = parts[2].to_string();
            let key = parts[3..].join("/");
            if !key.is_empty() {
                return Ok((bucket, key, config_endpoint));
            }
        }
        return Err(format!("Invalid object target URI '{}'", trimmed));
    }
    if trimmed.is_empty() {
        return Err("Target URI cannot be empty".to_string());
    }
    Ok((
        "default-bucket".to_string(),
        trimmed.to_string(),
        config_endpoint,
    ))
}

/// Shared uploader builder for both `write()` and streaming `Writer`.
pub(crate) async fn build_uploader(
    target: &str,
    config: &holonomy_core::config::resolver::ResolvedConfiguration,
) -> Result<
    (
        Arc<dyn holonomy_core::crypto::pme_encrypt::StorageUploader>,
        String,
    ),
    String,
> {
    if is_file_uri(target) {
        let local_path = file_uri_to_local_path(target)?;
        return Ok((
            Arc::new(crate::writer::LocalFileUploader {
                target_path: local_path,
            }),
            target.to_string(),
        ));
    }
    let storage_endpoint = if config.storage.endpoint.is_empty() {
        None
    } else {
        Some(config.storage.endpoint.clone())
    };
    let lower = target.trim().to_ascii_lowercase();
    let storage_region = if config.storage.region.is_empty() {
        if lower.starts_with("r2://") {
            Some("auto".to_string())
        } else {
            None
        }
    } else {
        Some(config.storage.region.clone())
    };
    let (bucket, key, endpoint) = parse_target(target, storage_endpoint)?;
    Ok((
        Arc::new(S3MultipartUploader::new(bucket, endpoint, storage_region, None, None).await),
        key,
    ))
}

/// Writes data implicitly using the globally resolved configuration.
#[pyfunction]
#[pyo3(signature = (batch, target, user_context=None, purpose=None, contract_json=None))]
fn write(
    py: Python<'_>,
    batch: PyArrowType<RecordBatch>,
    target: String,
    user_context: Option<String>,
    purpose: Option<String>,
    contract_json: Option<String>,
) -> PyResult<String> {
    let rt = get_runtime();
    let state = get_engine_state().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    let config = get_config();

    let result = py.detach(|| {
        rt.block_on(async {
            let user_ctx =
                resolve_caller_context(user_context.as_deref(), Some(&target), config).await?;
            let (uploader, _key) = build_uploader(&target, config).await?;

            let orchestrator = WriteOrchestrator::from_engine_state(state, uploader);
            orchestrator
                .write(
                    &batch.0,
                    &target,
                    purpose.as_deref(),
                    &user_ctx,
                    contract_json.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;

            if is_file_uri(&target) {
                Ok::<String, String>(
                    "Secure Write Successful. File written to local disk.".to_string(),
                )
            } else {
                let lower = target.to_ascii_lowercase();
                let backend = if lower.starts_with("r2://") {
                    "R2"
                } else if lower.starts_with("s3a://") {
                    "S3A"
                } else {
                    "S3"
                };
                Ok::<String, String>(format!(
                    "Secure Write Successful. File uploaded to {}.",
                    backend
                ))
            }
        })
    });

    match result {
        Ok(msg) => Ok(msg),
        Err(err_msg) => Err(pyo3::exceptions::PyRuntimeError::new_err(err_msg)),
    }
}

/// Helper method to expose active config for testing
#[pyfunction]
fn _get_active_config() -> PyResult<(String, String, String, u32)> {
    let config = get_config();
    Ok((
        config.kms.endpoint.clone(),
        config.kms.region.clone(),
        config.policy.central_bucket.clone(),
        config.policy.cache_ttl_hours,
    ))
}

#[pyfunction]
fn _cli_main(args: Vec<String>) -> PyResult<()> {
    let rt = get_runtime();
    rt.block_on(async {
        holonomy_cli::cli::run_cli_with_args(args).await;
    });
    Ok(())
}

fn effective_auth_with_env_fallback(
    base: &holonomy_core::config::resolver::ResolvedAuthConfig,
) -> holonomy_core::config::resolver::ResolvedAuthConfig {
    let mut auth = base.clone();
    if auth.issuer.trim().is_empty()
        && let Ok(v) = std::env::var("HOLONOMY_ISSUER")
    {
        auth.issuer = v;
    }
    if auth.client_id.trim().is_empty()
        && let Ok(v) = std::env::var("HOLONOMY_CLIENT_ID")
    {
        auth.client_id = v;
    }
    if auth
        .client_secret
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
        && let Ok(v) = std::env::var("HOLONOMY_CLIENT_SECRET")
        && !v.trim().is_empty()
    {
        auth.client_secret = Some(v);
    }
    if auth
        .scope
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
        && let Ok(v) = std::env::var("HOLONOMY_AUTH_SCOPE")
        && !v.trim().is_empty()
    {
        auth.scope = Some(v);
    }
    auth
}

#[pyfunction]
fn _active_identity_provider() -> PyResult<String> {
    let provider = get_config().auth.provider.trim();
    if !provider.is_empty() {
        return holonomy_core::auth::cloud_iam::normalize_identity_provider(provider)
            .map(str::to_string)
            .map_err(pyo3::exceptions::PyValueError::new_err);
    }
    if let Ok(v) = std::env::var("HOLONOMY_IDENTITY_PROVIDER")
        .or_else(|_| std::env::var("HOLONOMY_AUTH_PROVIDER"))
    {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return holonomy_core::auth::cloud_iam::normalize_identity_provider(trimmed)
                .map(str::to_string)
                .map_err(pyo3::exceptions::PyValueError::new_err);
        }
    }
    Ok("oidc".to_string())
}

#[pyfunction]
fn _is_mock_identity() -> bool {
    _active_identity_provider().is_ok_and(|p| p == "mock")
}

#[pyfunction]
fn _resolve_cloud_iam_identity(py: Python<'_>) -> PyResult<String> {
    let config = get_config();
    let provider = _active_identity_provider()?;
    let rt = get_runtime();
    let ctx = py
        .detach(|| {
            rt.block_on(async {
                holonomy_core::auth::cloud_iam::resolve_cloud_iam_identity(&provider, &config.kms)
                    .await
            })
        })
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    if provider == "gcp_iam"
        && let Some(email) = ctx.email.clone()
    {
        return Ok(email);
    }
    Ok(ctx.identity())
}

#[pyfunction]
fn _refresh_credentials_file(path: String) -> PyResult<String> {
    let rt = get_runtime();
    let auth_cfg = effective_auth_with_env_fallback(&get_config().auth);
    let refreshed = rt
        .block_on(async {
            holonomy_core::auth::oidc::refresh_credentials_file(
                std::path::Path::new(&path),
                &auth_cfg,
            )
            .await
        })
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    Ok(refreshed.access_token.clone())
}

#[pyfunction]
fn _fetch_client_credentials_token() -> PyResult<Option<String>> {
    let auth_cfg = effective_auth_with_env_fallback(&get_config().auth);
    let has_secret = auth_cfg
        .client_secret
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_secret {
        return Ok(None);
    }

    let rt = get_runtime();
    let creds = rt
        .block_on(async {
            holonomy_core::auth::oidc::fetch_client_credentials_token(&auth_cfg).await
        })
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
    Ok(Some(creds.access_token.clone()))
}

pub mod iceberg;
pub mod writer;

/// A Python module implemented in Rust.
#[pymodule]
fn _holonomy(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<writer::Writer>()?;
    m.add_function(wrap_pyfunction!(init, m)?)?;
    m.add_function(wrap_pyfunction!(flush_audit, m)?)?;
    m.add_function(wrap_pyfunction!(kms_stats, m)?)?;
    m.add_function(wrap_pyfunction!(reset_kms_stats, m)?)?;
    m.add_function(wrap_pyfunction!(read, m)?)?;
    m.add_function(wrap_pyfunction!(scan, m)?)?;
    m.add_function(wrap_pyfunction!(write, m)?)?;
    m.add_function(wrap_pyfunction!(iceberg::iceberg_scan_planned, m)?)?;
    m.add_function(wrap_pyfunction!(
        iceberg::iceberg_validate_partition_columns,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(iceberg::iceberg_write_data_file, m)?)?;
    m.add_function(wrap_pyfunction!(_get_active_config, m)?)?;
    m.add_function(wrap_pyfunction!(_debug_config_json, m)?)?;
    m.add_function(wrap_pyfunction!(_cli_main, m)?)?;
    m.add_function(wrap_pyfunction!(_active_identity_provider, m)?)?;
    m.add_function(wrap_pyfunction!(_is_mock_identity, m)?)?;
    m.add_function(wrap_pyfunction!(_resolve_cloud_iam_identity, m)?)?;
    m.add_function(wrap_pyfunction!(_refresh_credentials_file, m)?)?;
    m.add_function(wrap_pyfunction!(_fetch_client_credentials_token, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use holonomy_core::config::resolver::{
        ResolvedAuthConfig, ResolvedConfiguration, ResolvedKmsConfig, ResolvedPolicyConfig,
        ResolvedStorageConfig, ResolvedTelemetryConfig,
    };
    use holonomy_core::runtime::{build_engine_state, resolve_caller_context};

    #[test]
    fn test_engine_state_requires_bucket() {
        let mut kms_cfg = ResolvedKmsConfig::default();
        kms_cfg.provider = "mock".to_string();
        let mut mock_config = ResolvedConfiguration {
            kms: kms_cfg,
            policy: ResolvedPolicyConfig {
                central_bucket: "".to_string(),
                hash_salt: "dummy_salt".to_string(),
                cache_ttl_secs: 900,
                cache_ttl_hours: 24,
                public_key: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
                allow_unsigned_local: false,
            },
            auth: ResolvedAuthConfig::default(),
            telemetry: ResolvedTelemetryConfig {
                endpoint: "".to_string(),
                auth_token: None,
            },
            storage: ResolvedStorageConfig {
                endpoint: "".to_string(),
                region: "".to_string(),
            },
            license: Default::default(),
        };

        let result = build_engine_state(&mock_config);
        assert!(result.is_err());
        assert_eq!(
            result.err().unwrap(),
            "HOLONOMY_POLICY_BUCKET environment variable is required"
        );

        mock_config.policy.central_bucket = "test-bucket".to_string();
        let result = build_engine_state(&mock_config);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_parse_user_context_jwt() {
        let mock_config = ResolvedConfiguration {
            kms: ResolvedKmsConfig::default(),
            policy: ResolvedPolicyConfig {
                cache_ttl_hours: 24,
                ..Default::default()
            },
            auth: ResolvedAuthConfig {
                provider: "oidc".to_string(),
                jwks_url: "http://localhost:8080/jwks".to_string(),
                issuer: "http://localhost:8080/issuer".to_string(),
                ..Default::default()
            },
            telemetry: ResolvedTelemetryConfig {
                endpoint: "".to_string(),
                auth_token: None,
            },
            storage: ResolvedStorageConfig {
                endpoint: "".to_string(),
                region: "".to_string(),
            },
            license: Default::default(),
        };
        let raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwi.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        let result = resolve_caller_context(Some(raw_jwt), None, &mock_config).await;
        assert!(result.is_err(), "Should fail with invalid JWT");
        let err = result.unwrap_err();
        assert!(
            err.contains("JWT validation failed")
                || err.contains("Invalid JWT")
                || err.contains("MissingIdentityConfigurationError"),
            "Unexpected error: {}",
            err
        );
    }
}
