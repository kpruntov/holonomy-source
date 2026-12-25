use crate::adapters::aws::AwsAdapter;
use crate::adapters::gcp::GcpAdapter;
use crate::adapters::vault::VaultAdapter;
use crate::audit::broadcaster::{AuditBroadcaster, SinkConfig, flush_audit_buffer_sync_with_lock};
use crate::audit::ring_buffer::AuditRingBuffer;
use crate::auth::cloud_iam::{normalize_identity_provider, resolve_cloud_iam_identity};
use crate::auth::declared::resolve_declared_identity;
use crate::auth::jwt_validator::{IdentityTrustLevel, JwtValidator, UserContext};
use crate::auth::offline_token::verify_offline_token;
use crate::auth::oidc::discover_jwks_uri;
use crate::config::resolver::{
    ResolvedConfiguration, ResolvedFallbackKmsConfig, get_config, normalize_bucket_name,
};
use crate::crypto::dek_cache::DekCache;
use crate::local_kms::age_seal::AgeSealKmsAdapter;
use crate::local_kms::expand_tilde;
use crate::local_kms::keyfile::KeyfileKmsAdapter;
use crate::local_kms::mock_guard::{GuardedMockKmsProvider, guard_mock_target};
use crate::manager::crypto_manager::{
    CryptoManager, KmsProvider, KmsStatsSnapshot, NoneKmsProvider,
};
use crate::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use crate::manager::license_manager::resolve_and_verify_license;
use crate::manager::policy_manager::{PolicyManager, PolicyProvider};
use crate::policy::local_provider::LocalPolicyProvider;
use crate::policy::s3_provider::S3PolicyProvider;
use crate::schema::local_registry::LocalSchemaRegistryProvider;
use crate::schema::s3_registry::S3SchemaRegistryProvider;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// Shared, decoupled runtime state consumed identically by Python SDK, Iceberg gateway, and CLI.
pub struct EngineState {
    pub audit_buffer: Arc<AuditRingBuffer>,
    pub audit_sink: Option<SinkConfig>,
    pub audit_flush_lock: Arc<std::sync::Mutex<()>>,
    pub crypto_manager: Arc<CryptoManager>,
    pub policy_manager: Arc<PolicyManager>,
    pub governance_manager: Arc<GovernanceManager>,
    pub kms_provider_name: String,
    pub default_kms_key_id: Option<String>,
    pub kms_key_aliases: HashMap<String, String>,
    pub storage_endpoint: Option<String>,
    pub auth_provider: String,
}

impl EngineState {
    /// Synchronously drains buffered audit events to the configured local/stdout sink.
    /// Leaves `SinkConfig::SaaS` events queued without discarding them.
    pub fn flush_audit(&self) -> Result<usize, String> {
        match &self.audit_sink {
            Some(sink) => {
                flush_audit_buffer_sync_with_lock(&self.audit_buffer, sink, &self.audit_flush_lock)
            }
            None => Ok(0),
        }
    }

    pub fn is_mock_kms(&self) -> bool {
        self.kms_provider_name == "mock"
    }

    pub fn is_mock_auth(&self) -> bool {
        self.auth_provider == "mock"
    }
}

/// Lightweight runtime state containing KMS and audit wiring without requiring a policy bucket.
pub struct KmsAuditState {
    pub audit_buffer: Arc<AuditRingBuffer>,
    pub audit_sink: Option<SinkConfig>,
    pub audit_flush_lock: Arc<std::sync::Mutex<()>>,
    pub crypto_manager: Arc<CryptoManager>,
    pub kms_provider_name: String,
    pub default_kms_key_id: Option<String>,
    pub storage_endpoint: Option<String>,
    pub auth_provider: String,
}

impl KmsAuditState {
    /// Synchronously drains buffered audit events to the configured local/stdout sink.
    pub fn flush_audit(&self) -> Result<usize, String> {
        match &self.audit_sink {
            Some(sink) => {
                flush_audit_buffer_sync_with_lock(&self.audit_buffer, sink, &self.audit_flush_lock)
            }
            None => Ok(0),
        }
    }
}

static ENGINE_STATE: OnceLock<EngineState> = OnceLock::new();
static ENGINE_STATE_INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static BG_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn get_bg_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    if let Some(rt) = BG_RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to create background Tokio runtime: {}", e))?;
    let _ = BG_RUNTIME.set(rt);
    Ok(BG_RUNTIME.get().unwrap())
}

/// Enforces key domain separation between offline passport verification (`[auth] public_key`)
/// and policy signature verification (`[policy] public_key`).
pub fn validate_key_domain_separation(config: &ResolvedConfiguration) -> Result<(), String> {
    let auth_pk = config.auth.public_key.trim();
    let policy_pk = config.policy.public_key.trim();
    if !auth_pk.is_empty() && !policy_pk.is_empty() && auth_pk.eq_ignore_ascii_case(policy_pk) {
        return Err(
            "FATAL: [auth] public_key and [policy] public_key must be distinct Ed25519 keys for domain separation."
                .to_string(),
        );
    }
    Ok(())
}

/// Returns true when `raw` points to a local filesystem path or `file://` URI.
pub fn is_local_uri_or_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        return true;
    }
    if trimmed.contains("://") {
        return false;
    }
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
        || trimmed == "~"
}

/// Resolves the configured audit telemetry sink independently of KMS, auth, and policy storage.
pub fn resolve_audit_sink(config: &ResolvedConfiguration) -> Option<SinkConfig> {
    let ep = config.telemetry.endpoint.trim();
    if ep.is_empty() {
        return None;
    }
    if ep.eq_ignore_ascii_case("stdout") {
        return Some(SinkConfig::Stdout);
    }
    if is_local_uri_or_path(ep) {
        return Some(SinkConfig::LocalFile(ep.to_string()));
    }
    Some(SinkConfig::SaaS(
        ep.to_string(),
        config.telemetry.auth_token.clone(),
    ))
}

fn parse_ed25519_public_key_hex(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{} configuration is required for cryptographic verification",
            label
        ));
    }
    let decoded =
        hex::decode(trimmed).map_err(|_| format!("{} must be a valid hex string", label))?;
    decoded
        .try_into()
        .map_err(|_| format!("{} must be exactly 32 bytes (64 hex characters)", label))
}

fn normalize_primary_kms_name(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        "gcp".to_string()
    } else if trimmed == "local" {
        "keyfile".to_string()
    } else {
        trimmed
    }
}

fn kms_family_for_router(provider: &str) -> &'static str {
    match provider {
        "env" | "keyfile" | "local" => "keyfile",
        "age" => "age",
        "aws" => "aws",
        "gcp" => "gcp",
        "vault" => "vault",
        "none" => "none",
        "mock" => "mock",
        _ => "unknown",
    }
}

struct KmsAdapterParams<'a> {
    provider: &'a str,
    key_id: &'a str,
    endpoint: &'a str,
    region: &'a str,
    key_file: &'a str,
    key_dir: &'a str,
    token_file_path: &'a str,
    credential: &'a str,
    key_aliases: &'a HashMap<String, String>,
    storage_endpoint: Option<&'a str>,
    is_fallback: bool,
}

async fn build_kms_adapter(params: KmsAdapterParams<'_>) -> Result<Arc<dyn KmsProvider>, String> {
    let provider = params.provider.trim().to_ascii_lowercase();
    let effective_kid = params.key_id.trim();

    match provider.as_str() {
        "none" => {
            if params.is_fallback {
                return Err("FATAL: Fallback KMS provider 'none' is not permitted.".to_string());
            }
            Ok(Arc::new(NoneKmsProvider))
        }
        "keyfile" | "local" => {
            let mut allowed_env_vars = Vec::new();
            if let Some(var) = effective_kid.strip_prefix("env://") {
                let v = var.trim();
                if !v.is_empty() {
                    allowed_env_vars.push(v.to_string());
                }
            }
            for target_kid in params.key_aliases.values() {
                if let Some(var) = target_kid.trim().strip_prefix("env://") {
                    let v = var.trim();
                    if !v.is_empty() {
                        allowed_env_vars.push(v.to_string());
                    }
                }
            }
            let adapter = if !params.key_dir.trim().is_empty() {
                KeyfileKmsAdapter::from_key_dir(
                    effective_kid.to_string(),
                    Path::new(params.key_dir.trim()),
                )
            } else if !params.key_file.trim().is_empty() {
                KeyfileKmsAdapter::from_key_file(
                    effective_kid.to_string(),
                    Path::new(params.key_file.trim()),
                )
            } else if !params.credential.trim().is_empty() {
                KeyfileKmsAdapter::from_env(effective_kid.to_string(), Some(params.credential))
            } else {
                return Err(
                    "FATAL: 'keyfile' KMS requires kms.key_file, kms.key_dir, or kms.credential."
                        .to_string(),
                );
            }
            .map_err(|e| format!("Failed to initialize keyfile KMS adapter: {}", e))?;
            let adapter = if allowed_env_vars.is_empty() {
                adapter.with_env_lookup(false)
            } else {
                adapter.with_allowed_env_vars(allowed_env_vars)
            };
            Ok(Arc::new(adapter))
        }
        "env" => {
            let cred = {
                let c = params.credential.trim();
                if c.is_empty() { None } else { Some(c) }
            };
            if cred.is_none() && !effective_kid.starts_with("env://") {
                return Err(
                    "FATAL: 'env' KMS requires kms.key_id = 'env://<VAR>' or kms.credential."
                        .to_string(),
                );
            }
            let adapter = KeyfileKmsAdapter::from_env(effective_kid.to_string(), cred)
                .map_err(|e| format!("Failed to initialize env KMS adapter: {}", e))?;
            Ok(Arc::new(adapter))
        }
        "age" => {
            let mut adapter = AgeSealKmsAdapter::new(effective_kid.to_string());
            let mut loaded_any = false;

            if effective_kid.starts_with("age1") || effective_kid.starts_with("age://age1") {
                let pubkey = effective_kid
                    .strip_prefix("age://")
                    .unwrap_or(effective_kid);
                adapter = adapter
                    .with_recipient_str(effective_kid, pubkey)
                    .map_err(|e| format!("Invalid age recipient in key_id: {}", e))?;
                loaded_any = true;
            }

            for target_kid in params.key_aliases.values() {
                let t = target_kid.trim();
                if t.starts_with("age1") || t.starts_with("age://age1") {
                    let pubkey = t.strip_prefix("age://").unwrap_or(t);
                    adapter = adapter
                        .with_recipient_str(t, pubkey)
                        .map_err(|e| format!("Invalid age recipient in key_aliases: {}", e))?;
                    loaded_any = true;
                }
            }

            let cred = params.credential.trim();
            if !cred.is_empty() {
                if cred.contains("AGE-SECRET-KEY-1") {
                    adapter = adapter
                        .with_identity_str(effective_kid, cred)
                        .map_err(|e| format!("Invalid age identity in kms.credential: {}", e))?;
                } else if cred.starts_with("age1") || cred.starts_with("# public key:") {
                    adapter = adapter
                        .with_recipient_str(effective_kid, cred)
                        .map_err(|e| format!("Invalid age recipient in kms.credential: {}", e))?;
                } else {
                    adapter = adapter
                        .with_recipient_file(effective_kid, Path::new(cred))
                        .map_err(|e| format!("Failed to read age recipient file: {}", e))?;
                }
                loaded_any = true;
            }

            let key_file = params.key_file.trim();
            if !key_file.is_empty() {
                adapter = adapter
                    .with_key_file_auto(effective_kid, Path::new(key_file))
                    .map_err(|e| format!("Failed to load age key file: {}", e))?;
                loaded_any = true;
            }

            if !loaded_any {
                return Err(
                    "FATAL: 'age' KMS requires at least one age1... recipient public key or private identity file (kms.key_file / kms.credential / kms.key_id)."
                        .to_string(),
                );
            }
            Ok(Arc::new(adapter))
        }
        "aws" => {
            if !params.is_fallback && effective_kid.is_empty() {
                return Err("FATAL: HOLONOMY_KMS_KEY_ID is required for AWS KMS".to_string());
            }
            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
            if !params.endpoint.trim().is_empty() {
                loader = loader.endpoint_url(params.endpoint.trim());
            }
            if !params.region.trim().is_empty() {
                loader = loader.region(aws_config::Region::new(params.region.trim().to_string()));
            }
            let aws_cfg = loader.load().await;
            Ok(Arc::new(AwsAdapter::new(
                &aws_cfg,
                effective_kid.to_string(),
            )))
        }
        "gcp" => {
            if !params.is_fallback && effective_kid.is_empty() {
                return Err("FATAL: HOLONOMY_KMS_KEY_ID is required for GCP KMS".to_string());
            }
            let endpoint = {
                let e = params.endpoint.trim();
                if e.is_empty() {
                    None
                } else {
                    Some(e.to_string())
                }
            };
            let adapter = GcpAdapter::new_with_credentials(
                effective_kid.to_string(),
                endpoint,
                Some(params.credential),
                Some(params.token_file_path),
            )
            .await
            .map_err(|e| {
                format!(
                    "Failed to initialize GCP KMS Adapter. Are you logged in to GCP? Try running `gcloud auth application-default login`. Underlying error: {}",
                    e
                )
            })?;
            Ok(Arc::new(adapter))
        }
        "vault" => {
            if !params.is_fallback && effective_kid.is_empty() {
                return Err("FATAL: HOLONOMY_KMS_KEY_ID is required for Vault KMS".to_string());
            }
            let endpoint = params.endpoint.trim();
            if endpoint.is_empty() {
                return Err("FATAL: HOLONOMY_KMS_ENDPOINT is required for Vault KMS".to_string());
            }
            let mut token = params.credential.trim().to_string();
            if token.is_empty() && !params.token_file_path.trim().is_empty() {
                let expanded = expand_tilde(params.token_file_path.trim());
                token = std::fs::read_to_string(&expanded)
                    .map_err(|e| {
                        format!(
                            "FATAL: Failed to read Vault token from file {:?}: {}",
                            expanded, e
                        )
                    })?
                    .trim()
                    .to_string();
            }
            if token.is_empty() {
                token = std::env::var("VAULT_TOKEN").unwrap_or_default();
            }
            if token.is_empty() {
                return Err(
                    "FATAL: Vault KMS requires a token via config credential, token_file_path, or VAULT_TOKEN env var"
                        .to_string(),
                );
            }
            Ok(Arc::new(VaultAdapter::new(
                endpoint.to_string(),
                token,
                effective_kid.to_string(),
            )))
        }
        "azure" => Err("FATAL: Azure Key Vault KMS adapter is not yet implemented.".to_string()),
        "mock" => {
            if params.is_fallback {
                return Err(
                    "FATAL: Fallback KMS provider 'mock' is not permitted; fallbacks must be real read-only KMS adapters."
                        .to_string(),
                );
            }
            Ok(Arc::new(GuardedMockKmsProvider::new(
                params.storage_endpoint.map(str::to_string),
            )))
        }
        other => Err(format!(
            "FATAL: Unknown kms.provider '{}'. Expected 'none', 'keyfile', 'env', 'age', 'aws', 'gcp', 'vault', or 'mock'.",
            other
        )),
    }
}

async fn build_fallback_adapter(
    fb: &ResolvedFallbackKmsConfig,
    storage_endpoint: Option<&str>,
) -> Result<(String, Arc<dyn KmsProvider>), String> {
    let family = kms_family_for_router(&fb.provider.trim().to_ascii_lowercase());
    if family == "mock" || family == "none" {
        return Err(format!(
            "FATAL: Fallback KMS provider '{}' is not permitted; fallbacks must be real read-only KMS adapters.",
            fb.provider
        ));
    }
    let empty_aliases = HashMap::new();
    let adapter = build_kms_adapter(KmsAdapterParams {
        provider: &fb.provider,
        key_id: &fb.key_id,
        endpoint: &fb.endpoint,
        region: &fb.region,
        key_file: &fb.key_file,
        key_dir: &fb.key_dir,
        token_file_path: &fb.token_file_path,
        credential: &fb.credential,
        key_aliases: &empty_aliases,
        storage_endpoint,
        is_fallback: true,
    })
    .await?;
    Ok((family.to_string(), adapter))
}

/// Builds KMS, fallback KMS, DEK caches (honoring `dek_cache_ttl_secs`), and audit sink without
/// requiring `HOLONOMY_POLICY_BUCKET`.
pub async fn build_kms_audit_state_async(
    config: &ResolvedConfiguration,
) -> Result<KmsAuditState, String> {
    crate::config::resolver::validate_cache_ttl_env_vars().map_err(|e| e.to_string())?;
    validate_key_domain_separation(config)?;

    let auth_provider = normalize_identity_provider(&config.auth.provider)?.to_string();

    let audit_buffer = Arc::new(AuditRingBuffer::new(1000));
    let audit_flush_lock = Arc::new(std::sync::Mutex::new(()));
    let _ = resolve_and_verify_license(config).await;

    let audit_sink = resolve_audit_sink(config);
    if let Some(ref sink) = audit_sink {
        let broadcaster = AuditBroadcaster::new(
            audit_buffer.clone(),
            sink.clone(),
            100,
            Duration::from_millis(500),
            3,
        )
        .with_flush_lock(audit_flush_lock.clone());
        if tokio::runtime::Handle::try_current().is_ok() {
            broadcaster.start();
        } else if let Ok(rt) = get_bg_runtime() {
            let _guard = rt.enter();
            broadcaster.start();
        }
    }

    let storage_endpoint = {
        let ep = config.storage.endpoint.trim();
        if ep.is_empty() {
            None
        } else {
            Some(ep.to_string())
        }
    };

    // Assemble KMS strictly from `[kms]` — NEVER coupled to `policy.central_bucket`.
    let primary_provider = normalize_primary_kms_name(&config.kms.provider);
    let primary_adapter = build_kms_adapter(KmsAdapterParams {
        provider: &primary_provider,
        key_id: &config.kms.key_id,
        endpoint: &config.kms.endpoint,
        region: &config.kms.region,
        key_file: &config.kms.key_file,
        key_dir: &config.kms.key_dir,
        token_file_path: &config.kms.token_file_path,
        credential: &config.kms.credential,
        key_aliases: &config.kms.key_aliases,
        storage_endpoint: storage_endpoint.as_deref(),
        is_fallback: false,
    })
    .await?;

    let mut fallbacks = Vec::with_capacity(config.kms.fallback_providers.len());
    for fb in &config.kms.fallback_providers {
        fallbacks.push(build_fallback_adapter(fb, storage_endpoint.as_deref()).await?);
    }

    let dek_ttl_secs = config.kms.dek_cache_ttl_secs;
    let dek_cache = Arc::new(DekCache::new(Duration::from_secs(dek_ttl_secs)));
    let crypto_manager = Arc::new(
        CryptoManager::with_routing_and_ttl(
            dek_cache,
            primary_adapter,
            kms_family_for_router(&primary_provider),
            fallbacks,
            dek_ttl_secs,
        )
        .map_err(|e| format!("Failed to configure KMS routing: {}", e))?,
    );

    let default_kms_key_id = {
        let k = config.kms.key_id.trim();
        if k.is_empty() {
            None
        } else {
            Some(k.to_string())
        }
    };

    Ok(KmsAuditState {
        audit_buffer,
        audit_sink,
        audit_flush_lock,
        crypto_manager,
        kms_provider_name: primary_provider,
        default_kms_key_id,
        storage_endpoint,
        auth_provider,
    })
}

fn run_async_sync<T, F, Fut>(
    config: &ResolvedConfiguration,
    label: &'static str,
    build: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(ResolvedConfiguration) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    let cfg_owned = config.clone();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(build(cfg_owned)));
        }
        return std::thread::spawn(move || get_bg_runtime()?.block_on(build(cfg_owned)))
            .join()
            .map_err(|_| format!("{} initialization thread panicked", label))?;
    }
    let rt = get_bg_runtime()?;
    rt.block_on(build(cfg_owned))
}

/// Synchronous wrapper around `build_kms_audit_state_async`.
pub fn build_kms_audit_state(config: &ResolvedConfiguration) -> Result<KmsAuditState, String> {
    run_async_sync(config, "KmsAuditState", |cfg| async move {
        build_kms_audit_state_async(&cfg).await
    })
}

/// Assembles a decoupled `EngineState` asynchronously from `ResolvedConfiguration`.
pub async fn build_engine_state_async(
    config: &ResolvedConfiguration,
) -> Result<EngineState, String> {
    let base = build_kms_audit_state_async(config).await?;
    let storage_region = {
        let reg = config.storage.region.trim();
        if reg.is_empty() {
            None
        } else {
            Some(reg.to_string())
        }
    };

    // Assemble policy provider and contract registry strictly from `[policy]`.
    let bucket = normalize_bucket_name(&config.policy.central_bucket);
    if bucket.is_empty() {
        return Err("HOLONOMY_POLICY_BUCKET environment variable is required".to_string());
    }

    let is_local_dir = is_local_uri_or_path(&bucket);
    if config.policy.allow_unsigned_local && !is_local_dir {
        return Err(
            "FATAL: policy.allow_unsigned_local is permitted only on file:// local policy directories, never S3."
                .to_string(),
        );
    }
    if config.policy.allow_unsigned_local && !config.policy.public_key.trim().is_empty() {
        return Err(
            "FATAL: policy.allow_unsigned_local cannot be enabled when [policy] public_key is configured."
                .to_string(),
        );
    }

    let policy_cache_ttl_secs = config.policy.cache_ttl_secs;
    let (policy_manager, schema_registry): (Arc<PolicyManager>, Arc<dyn SchemaRegistryProvider>) =
        if is_local_dir {
            let manager = if !config.policy.public_key.trim().is_empty() {
                let key_bytes =
                    parse_ed25519_public_key_hex(&config.policy.public_key, "HOLONOMY_PUBLIC_KEY")?;
                let provider: Arc<dyn PolicyProvider> =
                    Arc::new(LocalPolicyProvider::from_uri_strict_signed(&bucket)?);
                Arc::new(
                    PolicyManager::with_public_key(provider, key_bytes)
                        .with_cache_ttl_secs(policy_cache_ttl_secs),
                )
            } else if config.policy.allow_unsigned_local {
                let provider: Arc<dyn PolicyProvider> =
                    Arc::new(LocalPolicyProvider::from_uri_explicit_unsigned(&bucket)?);
                Arc::new(
                    PolicyManager::new_explicit_unsigned_guardrail(provider)
                        .with_cache_ttl_secs(policy_cache_ttl_secs),
                )
            } else {
                return Err(
                    "HOLONOMY_PUBLIC_KEY configuration is required for local file:// policy verification (or set allow_unsigned_local=true with encryption.mode='guardrail_only')."
                        .to_string(),
                );
            };
            let registry: Arc<dyn SchemaRegistryProvider> =
                Arc::new(LocalSchemaRegistryProvider::from_uri(&bucket)?);
            (manager, registry)
        } else {
            let key_bytes =
                parse_ed25519_public_key_hex(&config.policy.public_key, "HOLONOMY_PUBLIC_KEY")?;
            let provider: Arc<dyn PolicyProvider> = Arc::new(S3PolicyProvider::new(
                bucket.clone(),
                base.storage_endpoint.clone(),
                storage_region.clone(),
            ));
            let manager = Arc::new(
                PolicyManager::with_public_key(provider, key_bytes)
                    .with_cache_ttl_secs(policy_cache_ttl_secs),
            );
            let registry: Arc<dyn SchemaRegistryProvider> =
                Arc::new(S3SchemaRegistryProvider::new(
                    bucket,
                    base.storage_endpoint.clone(),
                    storage_region,
                ));
            (manager, registry)
        };

    let governance_manager = Arc::new(GovernanceManager::new(schema_registry));

    Ok(EngineState {
        audit_buffer: base.audit_buffer,
        audit_sink: base.audit_sink,
        audit_flush_lock: base.audit_flush_lock,
        crypto_manager: base.crypto_manager,
        policy_manager,
        governance_manager,
        kms_provider_name: base.kms_provider_name,
        default_kms_key_id: base.default_kms_key_id,
        kms_key_aliases: config.kms.key_aliases.clone(),
        storage_endpoint: base.storage_endpoint,
        auth_provider: base.auth_provider,
    })
}

/// Synchronous wrapper around `build_engine_state_async`.
pub fn build_engine_state(config: &ResolvedConfiguration) -> Result<EngineState, String> {
    run_async_sync(config, "EngineState", |cfg| async move {
        build_engine_state_async(&cfg).await
    })
}

/// Returns the lazily initialized global `EngineState` singleton.
pub fn get_engine_state() -> Result<&'static EngineState, String> {
    if let Some(state) = ENGINE_STATE.get() {
        return Ok(state);
    }
    let _guard = ENGINE_STATE_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(state) = ENGINE_STATE.get() {
        return Ok(state);
    }
    let config = get_config();
    let state = build_engine_state(config)?;
    let _ = ENGINE_STATE.set(state);
    Ok(ENGINE_STATE.get().unwrap())
}

/// Flushes buffered audit events on the active global `EngineState` before process exit.
pub fn flush_active_audit_sink() -> Result<usize, String> {
    match ENGINE_STATE.get() {
        Some(state) => state.flush_audit(),
        None => Ok(0),
    }
}

/// Returns a non-secret snapshot of KMS call and cache counters on the active `EngineState`.
pub fn get_kms_stats() -> KmsStatsSnapshot {
    match ENGINE_STATE.get() {
        Some(state) => state.crypto_manager.kms_stats(),
        None => KmsStatsSnapshot::default(),
    }
}

/// Resets KMS call and cache counters on the active `EngineState`.
pub fn reset_kms_stats() {
    if let Some(state) = ENGINE_STATE.get() {
        state.crypto_manager.reset_kms_stats();
    }
}

fn load_token_from_env_or_file(config: &ResolvedConfiguration) -> Option<Zeroizing<String>> {
    if let Ok(env_jwt) = std::env::var("HOLONOMY_JWT") {
        let trimmed = env_jwt.trim();
        if !trimmed.is_empty() {
            return Some(Zeroizing::new(trimmed.to_string()));
        }
    }

    let path = if let Some(ref cred_path) = config.auth.credential_file
        && !cred_path.trim().is_empty()
    {
        expand_tilde(cred_path)
    } else {
        let home = dirs::home_dir()?;
        home.join(".holonomy").join("credentials")
    };

    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        for field in ["id_token", "access_token", "token"] {
            if let Some(tok) = val.get(field).and_then(|v| v.as_str())
                && !tok.trim().is_empty()
            {
                return Some(Zeroizing::new(tok.trim().to_string()));
            }
        }
        return None;
    }
    Some(Zeroizing::new(trimmed.to_string()))
}

/// Unified caller authentication dispatch across all 6 identity providers for reads and writes.
pub async fn resolve_caller_context(
    token_or_ctx: Option<&str>,
    target_uri: Option<&str>,
    config: &ResolvedConfiguration,
) -> Result<UserContext, String> {
    validate_key_domain_separation(config)?;
    let provider = normalize_identity_provider(&config.auth.provider)?;
    let storage_endpoint = {
        let ep = config.storage.endpoint.trim();
        if ep.is_empty() { None } else { Some(ep) }
    };

    match provider {
        "mock" => {
            guard_mock_target(target_uri, storage_endpoint, "Auth").map_err(|e| e.to_string())?;
            let principal = token_or_ctx
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mock-user")
                .to_string();
            Ok(UserContext {
                sub: Some(principal.clone()),
                client_id: None,
                email: None,
                principals: vec![principal],
                trust_level: IdentityTrustLevel::Mock,
                allowed_purposes: None,
                token_lifetime_secs: None,
                extra: HashMap::new(),
            })
        }
        "declared" => {
            if let Some(raw) = token_or_ctx
                && raw.split(',').any(crate::auth::declared::looks_like_jwt)
            {
                return Err(
                    "Refusing raw JWT in 'declared' auth mode (configure auth.provider = 'signed_token' or 'oidc') to prevent token leakage into audit logs."
                        .to_string(),
                );
            }
            Ok(resolve_declared_identity(token_or_ctx))
        }
        "signed_token" => {
            let pub_key_hex = config.auth.public_key.trim();
            if pub_key_hex.is_empty() {
                return Err(
                    "MissingIdentityConfigurationError: [auth] public_key (HOLONOMY_AUTH_PUBLIC_KEY) is required for signed_token authentication."
                        .to_string(),
                );
            }
            let raw_token = token_or_ctx
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_string()))
                .or_else(|| load_token_from_env_or_file(config))
                .ok_or_else(|| {
                    "MissingIdentityError: signed_token authentication requires a holonomy-passport+jwt credential (argument, HOLONOMY_JWT, or credential file)."
                        .to_string()
                })?;
            verify_offline_token(&raw_token, pub_key_hex)
        }
        "aws_iam" | "gcp_iam" => resolve_cloud_iam_identity(provider, &config.kms).await,
        "oidc" => {
            let raw_token = token_or_ctx
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_string()))
                .or_else(|| load_token_from_env_or_file(config))
                .ok_or_else(|| {
                    "MissingIdentityError: user_context JWT is required for OIDC authentication."
                        .to_string()
                })?;

            let issuer = config.auth.issuer.trim();
            if issuer.is_empty() {
                return Err(
                    "MissingIdentityConfigurationError: issuer configuration is required. You must explicitly configure this to match your Identity Provider's issuer claim."
                        .to_string(),
                );
            }
            let jwks_url = if config.auth.jwks_url.trim().is_empty() {
                discover_jwks_uri(issuer).await.map_err(|e| {
                    format!(
                        "MissingIdentityConfigurationError: jwks_url was not configured and OIDC discovery failed for issuer '{}': {}",
                        issuer, e
                    )
                })?
            } else {
                config.auth.jwks_url.clone()
            };
            let validator =
                JwtValidator::new(jwks_url, config.auth.audience.clone(), issuer.to_string());
            validator.validate_token(&raw_token).await
        }
        other => Err(format!("Unsupported identity_provider '{}'", other)),
    }
}
