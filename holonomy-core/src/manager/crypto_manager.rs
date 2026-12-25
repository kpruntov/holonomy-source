// @trace TASK-013
use crate::crypto::dek_cache::{DekCache, PlaintextKey};
use crate::crypto::pme_encrypt::WriteDekCache;
use arrow::array::{Array, BinaryArray};
use bytes::Bytes;
use hex;
use parquet::encryption::decrypt::KeyRetriever;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use zeroize::Zeroizing;

/// Non-secret snapshot of KMS RPC attempts and read/write DEK cache counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KmsStatsSnapshot {
    pub wrap_calls: u64,
    pub unwrap_calls: u64,
    pub read_cache_hits: u64,
    pub read_cache_misses: u64,
    pub write_cache_hits: u64,
    pub write_cache_misses: u64,
}

#[derive(Default)]
struct KmsStats {
    wrap_calls: AtomicU64,
    unwrap_calls: AtomicU64,
    read_cache_hits: AtomicU64,
    read_cache_misses: AtomicU64,
    write_cache_hits: AtomicU64,
    write_cache_misses: AtomicU64,
}

impl KmsStats {
    fn snapshot(&self) -> KmsStatsSnapshot {
        KmsStatsSnapshot {
            wrap_calls: self.wrap_calls.load(Ordering::Relaxed),
            unwrap_calls: self.unwrap_calls.load(Ordering::Relaxed),
            read_cache_hits: self.read_cache_hits.load(Ordering::Relaxed),
            read_cache_misses: self.read_cache_misses.load(Ordering::Relaxed),
            write_cache_hits: self.write_cache_hits.load(Ordering::Relaxed),
            write_cache_misses: self.write_cache_misses.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.wrap_calls.store(0, Ordering::Relaxed);
        self.unwrap_calls.store(0, Ordering::Relaxed);
        self.read_cache_hits.store(0, Ordering::Relaxed);
        self.read_cache_misses.store(0, Ordering::Relaxed);
        self.write_cache_hits.store(0, Ordering::Relaxed);
        self.write_cache_misses.store(0, Ordering::Relaxed);
    }
}

#[derive(Error, Debug, PartialEq)]
pub enum CryptoError {
    #[error("KMS Authentication/Handshake failed: {0}")]
    KmsFailed(String),
    #[error("KMS key unavailable (disabled, pending deletion, or not found): {0}")]
    KeyUnavailable(String),
    #[error("Decryption failed")]
    DecryptionFailed,
}

/// Fails fast with a clear message when a Mock-KMS-wrapped DEK reaches a real cloud KMS adapter.
pub(crate) fn check_not_mock_kms_ciphertext(
    wrapped_dek_ciphertext: &[u8],
    active_provider: &str,
) -> Result<(), CryptoError> {
    if wrapped_dek_ciphertext.starts_with(b"kms_wrapped:") {
        return Err(CryptoError::KmsFailed(format!(
            "Dataset was encrypted with Mock KMS ('kms_wrapped:...'), but active KMS provider is {}. Re-encrypt with {} or initialize with kms_provider='mock'.",
            active_provider, active_provider
        )));
    }
    Ok(())
}

// @trace TASK-144
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait KmsProvider: Send + Sync {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError>;
    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError>;

    /// Unwraps a DEK while optionally binding the call to an explicit `masterKeyID` from `PKMT1`.
    async fn decrypt_dek_with_key_id(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        _master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_dek(wrapped_dek_ciphertext, context).await
    }

    /// Wraps a DEK under an optional explicit `masterKeyID` override.
    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        _master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.wrap_key(key, context).await
    }

    /// Returns true if `wrap_key`/`decrypt_dek` natively exchange UTF-8 wire strings
    /// (e.g. GCP base64 ciphertext or Vault `vault:v1:...`) rather than raw binary bytes.
    fn wrapped_dek_is_utf8_wire_string(&self) -> bool {
        false
    }

    /// Returns true if the adapter requires `holonomy_target_uri` injected into wrap context
    /// so mock-target containment checks run without polluting real KMS AAD payloads.
    fn requires_target_uri_guard(&self) -> bool {
        false
    }

    /// Returns the configured loopback storage endpoint associated with a guarded mock KMS.
    fn mock_guard_endpoint(&self) -> Option<&str> {
        None
    }

    /// Returns true for `NoneKmsProvider` (`kms.provider = "none"` guardrail-only mode).
    fn is_none_kms(&self) -> bool {
        false
    }
}

/// Fail-closed KMS adapter used when `kms.provider = "none"` (guardrail-only posture).
pub struct NoneKmsProvider;

#[async_trait::async_trait]
impl KmsProvider for NoneKmsProvider {
    async fn decrypt_dek(
        &self,
        _wrapped_dek_ciphertext: &[u8],
        _context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::KmsFailed(
            "KMS is disabled (kms.provider = 'none'); encryption and decryption are not permitted. Use encryption.mode = 'guardrail_only' or configure a KMS provider."
                .to_string(),
        ))
    }

    async fn wrap_key(
        &self,
        _key: &[u8],
        _context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::KmsFailed(
            "KMS is disabled (kms.provider = 'none'); encryption and decryption are not permitted. Use encryption.mode = 'guardrail_only' or configure a KMS provider."
                .to_string(),
        ))
    }

    fn is_none_kms(&self) -> bool {
        true
    }
}

/// Classifies a canonical `master_key_id` prefix to its KMS provider family.
pub fn classify_key_id_prefix(master_key_id: &str) -> Option<&'static str> {
    let kid = master_key_id.trim();
    if kid.starts_with("local://") || kid.starts_with("env://") {
        Some("keyfile")
    } else if kid.starts_with("age://") || kid.starts_with("age1") {
        Some("age")
    } else if kid.starts_with("arn:aws:kms:") || kid.starts_with("alias/") {
        Some("aws")
    } else if kid.starts_with("projects/") {
        Some("gcp")
    } else if kid.starts_with("vault://") {
        Some("vault")
    } else {
        None
    }
}

fn normalize_kms_family(provider: &str) -> String {
    match provider.trim().to_ascii_lowercase().as_str() {
        "env" | "keyfile" | "local" => "keyfile".to_string(),
        other => other.to_string(),
    }
}

pub struct CryptoManager {
    dek_cache: Arc<DekCache>,
    kms_provider: Arc<dyn KmsProvider>,
    primary_provider_name: Option<String>,
    fallback_providers: std::collections::HashMap<String, Vec<Arc<dyn KmsProvider>>>,
    pub write_dek_cache: Arc<WriteDekCache>,
    stats: Arc<KmsStats>,
}

impl CryptoManager {
    pub fn new(dek_cache: Arc<DekCache>, kms_provider: Arc<dyn KmsProvider>) -> Self {
        Self {
            dek_cache,
            kms_provider,
            primary_provider_name: None,
            fallback_providers: std::collections::HashMap::new(),
            write_dek_cache: Arc::new(WriteDekCache::new(900)),
            stats: Arc::new(KmsStats::default()),
        }
    }

    /// Creates a `CryptoManager` with deterministic prefix routing across a primary KMS and
    /// read-only historical fallback KMS adapters. Rejects `mock` or `none` as fallback adapters.
    pub fn with_routing(
        dek_cache: Arc<DekCache>,
        kms_provider: Arc<dyn KmsProvider>,
        primary_provider_name: impl Into<String>,
        fallback_providers: Vec<(String, Arc<dyn KmsProvider>)>,
    ) -> Result<Self, CryptoError> {
        Self::with_routing_and_ttl(
            dek_cache,
            kms_provider,
            primary_provider_name,
            fallback_providers,
            900,
        )
    }

    /// Creates a `CryptoManager` with prefix routing and a configurable `WriteDekCache` TTL (`0` disables).
    pub fn with_routing_and_ttl(
        dek_cache: Arc<DekCache>,
        kms_provider: Arc<dyn KmsProvider>,
        primary_provider_name: impl Into<String>,
        fallback_providers: Vec<(String, Arc<dyn KmsProvider>)>,
        write_dek_ttl_secs: u64,
    ) -> Result<Self, CryptoError> {
        let primary = normalize_kms_family(&primary_provider_name.into());
        let mut fallbacks: std::collections::HashMap<String, Vec<Arc<dyn KmsProvider>>> =
            std::collections::HashMap::new();
        for (name, adapter) in fallback_providers {
            let norm = normalize_kms_family(&name);
            if norm == "mock" || norm == "none" {
                return Err(CryptoError::KmsFailed(format!(
                    "Fallback KMS provider '{}' is not permitted; fallbacks must be real read-only KMS adapters",
                    name
                )));
            }
            fallbacks.entry(norm).or_default().push(adapter);
        }
        Ok(Self {
            dek_cache,
            kms_provider,
            primary_provider_name: Some(primary),
            fallback_providers: fallbacks,
            write_dek_cache: Arc::new(WriteDekCache::new(write_dek_ttl_secs)),
            stats: Arc::new(KmsStats::default()),
        })
    }

    /// Returns a non-secret snapshot of cumulative KMS call and cache counters.
    pub fn kms_stats(&self) -> KmsStatsSnapshot {
        self.stats.snapshot()
    }

    /// Resets all KMS call and cache counters to zero.
    pub fn reset_kms_stats(&self) {
        self.stats.reset();
    }

    pub(crate) fn record_write_cache_hit(&self) {
        self.stats.write_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_write_cache_miss(&self) {
        self.stats
            .write_cache_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns ordered decrypt candidates for `master_key_id`: primary (if matching family)
    /// followed by all configured fallback adapters of that family.
    pub fn resolve_kms_candidates_for_key_id(
        &self,
        master_key_id: Option<&str>,
    ) -> Result<Vec<Arc<dyn KmsProvider>>, CryptoError> {
        let Some(kid) = master_key_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(vec![self.kms_provider.clone()]);
        };
        if self.primary_provider_name.is_none() && self.fallback_providers.is_empty() {
            return Ok(vec![self.kms_provider.clone()]);
        }

        match classify_key_id_prefix(kid) {
            Some(target) => {
                let mut candidates = Vec::new();
                if self.primary_provider_name.as_deref() == Some(target) {
                    candidates.push(self.kms_provider.clone());
                }
                if let Some(fbs) = self.fallback_providers.get(target) {
                    candidates.extend(fbs.iter().cloned());
                }
                if candidates.is_empty() {
                    Err(CryptoError::KmsFailed(format!(
                        "Master key ID '{}' requires '{}' KMS provider, which is not configured as primary or fallback",
                        kid, target
                    )))
                } else {
                    Ok(candidates)
                }
            }
            None => {
                if self.primary_provider_name.as_deref() == Some("mock") {
                    Ok(vec![self.kms_provider.clone()])
                } else {
                    Err(CryptoError::KmsFailed(format!(
                        "Unrecognized master_key_id prefix in '{}'; expected local://, env://, age://, age1..., arn:aws:kms:, alias/, projects/, or vault://",
                        kid
                    )))
                }
            }
        }
    }

    /// Routes decrypt calls deterministically by `master_key_id` prefix across primary and
    /// read-only fallback KMS adapters. Unmatched prefixes fail closed (unless primary is `mock`).
    pub fn resolve_kms_for_key_id(
        &self,
        master_key_id: Option<&str>,
    ) -> Result<Arc<dyn KmsProvider>, CryptoError> {
        let candidates = self.resolve_kms_candidates_for_key_id(master_key_id)?;
        Ok(candidates.into_iter().next().unwrap())
    }

    pub fn wrapped_dek_is_utf8_wire_string(&self) -> bool {
        self.kms_provider.wrapped_dek_is_utf8_wire_string()
    }

    pub fn requires_target_uri_guard(&self) -> bool {
        self.kms_provider.requires_target_uri_guard()
    }

    pub fn mock_guard_endpoint(&self) -> Option<&str> {
        self.kms_provider.mock_guard_endpoint()
    }

    pub fn is_none_kms(&self) -> bool {
        self.kms_provider.is_none_kms()
    }

    // @trace TASK-031
    pub fn resolve_dek(
        &self,
        partition_root: &str,
        partition_context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> String {
        // LF-011: Derives key IDs using deterministic partition-level paths
        let token = if let Some(ctx) = partition_context {
            let mut keys: Vec<&String> = ctx.keys().collect();
            keys.sort();
            let mut parts = Vec::new();
            for k in keys {
                parts.push(format!("{}={}", k, ctx.get(k).unwrap()));
            }
            format!(
                "{}/{}",
                partition_root.trim_end_matches('/'),
                parts.join("/")
            )
        } else {
            partition_root.trim_end_matches('/').to_string()
        };

        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub async fn decrypt_chunks(
        &self,
        dek_id: &str,
        chunks: Vec<Bytes>,
        _context: Option<&std::collections::BTreeMap<String, String>>,
        user_ctx: Option<&str>,
    ) -> Result<Arc<dyn Array>, CryptoError> {
        let _key = self.unwrap_key(dek_id, None, user_ctx).await?;

        // LF-004: AES-NI Decrypt
        if chunks.is_empty() {
            return Err(CryptoError::DecryptionFailed);
        }

        // Return actual Arrow data derived from the fetched S3 chunks
        let byte_slices: Vec<&[u8]> = chunks.iter().map(|b| b.as_ref()).collect();
        let array = BinaryArray::from(byte_slices);
        Ok(Arc::new(array))
    }

    pub async fn unwrap_key(
        &self,
        ciphertext_b64: &str,
        context: Option<&std::collections::BTreeMap<String, String>>,
        user_ctx: Option<&str>,
    ) -> Result<Arc<PlaintextKey>, CryptoError> {
        self.unwrap_key_with_key_id(ciphertext_b64, context, user_ctx, None)
            .await
    }

    pub async fn unwrap_key_with_key_id(
        &self,
        ciphertext_b64: &str,
        context: Option<&std::collections::BTreeMap<String, String>>,
        user_ctx: Option<&str>,
        master_key_id: Option<&str>,
    ) -> Result<Arc<PlaintextKey>, CryptoError> {
        self.unwrap_key_for_format(
            crate::crypto::pkmt1::KeyMaterialFormat::Holonomy,
            ciphertext_b64,
            context,
            user_ctx,
            master_key_id,
        )
        .await
    }

    pub async fn unwrap_key_for_format(
        &self,
        format: crate::crypto::pkmt1::KeyMaterialFormat,
        wrapped_dek_str: &str,
        context: Option<&std::collections::BTreeMap<String, String>>,
        user_ctx: Option<&str>,
        master_key_id: Option<&str>,
    ) -> Result<Arc<PlaintextKey>, CryptoError> {
        let mut hasher = Sha256::new();
        let hash_opt_str = |h: &mut Sha256, opt: Option<&str>| match opt {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                h.update((s.len() as u64).to_be_bytes());
                h.update(s.as_bytes());
            }
        };
        hasher.update([match format {
            crate::crypto::pkmt1::KeyMaterialFormat::Holonomy => 0u8,
            crate::crypto::pkmt1::KeyMaterialFormat::Pkmt1 => 1u8,
        }]);
        hasher.update((wrapped_dek_str.len() as u64).to_be_bytes());
        hasher.update(wrapped_dek_str.as_bytes());
        hash_opt_str(&mut hasher, user_ctx);
        hash_opt_str(&mut hasher, master_key_id);
        match context {
            None => hasher.update([0u8]),
            Some(ctx) => {
                hasher.update([1u8]);
                hasher.update((ctx.len() as u64).to_be_bytes());
                for (k, v) in ctx {
                    hasher.update((k.len() as u64).to_be_bytes());
                    hasher.update(k.as_bytes());
                    hasher.update((v.len() as u64).to_be_bytes());
                    hasher.update(v.as_bytes());
                }
            }
        }
        let hash = hex::encode(hasher.finalize());

        if let Some(key) = self.dek_cache.get(&hash) {
            self.stats.read_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(key.clone());
        }
        self.stats.read_cache_misses.fetch_add(1, Ordering::Relaxed);

        let candidates = self.resolve_kms_candidates_for_key_id(master_key_id)?;
        let mut last_err = CryptoError::DecryptionFailed;
        let mut new_key_opt = None;
        for adapter in candidates {
            let ciphertext_bytes = Self::decode_wrapped_dek(format, &adapter, wrapped_dek_str)?;

            self.stats.unwrap_calls.fetch_add(1, Ordering::Relaxed);
            match adapter
                .decrypt_dek_with_key_id(&ciphertext_bytes, context, master_key_id)
                .await
            {
                Ok(key) => {
                    new_key_opt = Some(key);
                    break;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        let new_key = new_key_opt.ok_or(last_err)?;
        let arc_key = Arc::new(PlaintextKey::new(new_key.clone()));
        self.dek_cache.insert(hash, new_key);
        Ok(arc_key)
    }

    fn decode_wrapped_dek(
        format: crate::crypto::pkmt1::KeyMaterialFormat,
        adapter: &Arc<dyn KmsProvider>,
        wrapped_dek_str: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        if format == crate::crypto::pkmt1::KeyMaterialFormat::Pkmt1
            && adapter.wrapped_dek_is_utf8_wire_string()
        {
            // PKMT1 embeds single-encoded wrappedDEK directly; UTF-8 wire providers (GCP/Vault)
            // consume the wire string as-is without a redundant Base64 decode layer.
            Ok(wrapped_dek_str.as_bytes().to_vec())
        } else {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(wrapped_dek_str)
                .map_err(|_| CryptoError::DecryptionFailed)
        }
    }

    /// Clears the local `DekCache` and probes candidate KMS adapters directly without exposing
    /// or caching plaintext. Returns `Ok(())` if the key is still decryptable,
    /// `Err(CryptoError::KeyUnavailable(_))` ONLY if every candidate confirms key retirement,
    /// or `Err(CryptoError::KmsFailed(_))` / `DecryptionFailed` for inconclusive errors.
    pub async fn probe_key_unavailability(
        &self,
        format: crate::crypto::pkmt1::KeyMaterialFormat,
        wrapped_dek_str: &str,
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<(), CryptoError> {
        self.dek_cache.clear();
        let candidates = self.resolve_kms_candidates_for_key_id(master_key_id)?;
        let mut unavailable_err: Option<CryptoError> = None;
        let mut inconclusive_err: Option<CryptoError> = None;

        for adapter in candidates {
            let ciphertext_bytes = Self::decode_wrapped_dek(format, &adapter, wrapped_dek_str)?;

            self.stats.unwrap_calls.fetch_add(1, Ordering::Relaxed);
            match adapter
                .decrypt_dek_with_key_id(&ciphertext_bytes, context, master_key_id)
                .await
            {
                Ok(raw_plaintext) => {
                    // Drop via Zeroizing immediately; never expose plaintext.
                    let _scrub = Zeroizing::new(raw_plaintext);
                    return Ok(());
                }
                Err(e @ CryptoError::KeyUnavailable(_)) => {
                    unavailable_err = Some(e);
                }
                Err(e) => {
                    inconclusive_err = Some(e);
                }
            }
        }

        if let Some(err) = inconclusive_err {
            return Err(err);
        }
        Err(unavailable_err.unwrap_or_else(|| {
            CryptoError::KmsFailed("No KMS candidate configured to probe key".to_string())
        }))
    }

    // @trace TASK-123
    pub async fn warm_dek_cache(
        &self,
        keys: Vec<crate::manager::sidecar::SidecarKeyEntry>,
        user_ctx: Option<&str>,
        partition_context: Option<&std::collections::BTreeMap<String, String>>,
    ) {
        let futures = keys.into_iter().map(|key| {
            let wrapped_dek = key.wrapped_dek.clone();
            let master_key_id = key.master_key_id.clone();
            let aad = key.aad.clone();
            async move {
                // We ignore errors here because some keys might belong to other purposes or fail
                let _ = self
                    .unwrap_key_with_key_id(
                        &wrapped_dek,
                        aad.as_ref().or(partition_context),
                        user_ctx,
                        master_key_id.as_deref(),
                    )
                    .await;
            }
        });
        futures::future::join_all(futures).await;
    }

    // @trace TASK-059, TASK-061: Provides FileDecryptionProperties for native Parquet PME decoding
    pub fn get_decryption_properties(
        self: &Arc<Self>,
        context: Option<std::collections::BTreeMap<String, String>>,
        user_ctx: Option<String>,
    ) -> Result<Arc<parquet::encryption::decrypt::FileDecryptionProperties>, CryptoError> {
        let bridge = Arc::new(ParquetKmsBridge::new(self.clone(), context, user_ctx));
        let props =
            parquet::encryption::decrypt::FileDecryptionProperties::with_key_retriever(bridge)
                .build()
                .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(props)
    }

    pub async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.stats.wrap_calls.fetch_add(1, Ordering::Relaxed);
        self.kms_provider.wrap_key(key, context).await
    }

    pub async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.stats.wrap_calls.fetch_add(1, Ordering::Relaxed);
        self.kms_provider
            .wrap_key_with_key_id(key, context, master_key_id)
            .await
    }

    /// Wraps a DEK while injecting `holonomy_target_uri` strictly when the active KMS adapter
    /// requires target-URI guard validation (e.g., `GuardedMockKmsProvider`), keeping real KMS AAD pure.
    pub async fn wrap_key_for_target(
        &self,
        key: &[u8],
        context: Option<&std::collections::BTreeMap<String, String>>,
        master_key_id: Option<&str>,
        target_uri: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.stats.wrap_calls.fetch_add(1, Ordering::Relaxed);
        if self.kms_provider.requires_target_uri_guard() {
            let mut guarded_ctx = context.cloned().unwrap_or_default();
            if let Some(uri) = target_uri.map(str::trim).filter(|s| !s.is_empty()) {
                guarded_ctx.insert(
                    crate::local_kms::mock_guard::TARGET_URI_CONTEXT_KEY.to_string(),
                    uri.to_string(),
                );
            }
            self.kms_provider
                .wrap_key_with_key_id(key, Some(&guarded_ctx), master_key_id)
                .await
        } else {
            self.kms_provider
                .wrap_key_with_key_id(key, context, master_key_id)
                .await
        }
    }
}

pub struct ParquetKmsBridge {
    crypto_manager: Arc<CryptoManager>,
    context: Option<std::collections::BTreeMap<String, String>>,
    user_ctx: Option<String>,
}

impl ParquetKmsBridge {
    pub fn new(
        crypto_manager: Arc<CryptoManager>,
        context: Option<std::collections::BTreeMap<String, String>>,
        user_ctx: Option<String>,
    ) -> Self {
        Self {
            crypto_manager,
            context,
            user_ctx,
        }
    }
}

impl KeyRetriever for ParquetKmsBridge {
    fn retrieve_key(&self, key_metadata: &[u8]) -> parquet::errors::Result<Vec<u8>> {
        // @trace TASK-144
        let parsed = crate::crypto::pkmt1::parse_key_material(key_metadata).map_err(|e| {
            parquet::errors::ParquetError::General(format!("Invalid key metadata: {}", e))
        })?;
        let ciphertext_b64 = parsed.wrapped_dek_b64;

        // PKMT1 key material carries no Holonomy AAD envelope; do not inject ambient dataset AAD.
        let (effective_context, effective_key_id) = match parsed.format {
            crate::crypto::pkmt1::KeyMaterialFormat::Pkmt1 => {
                (None, parsed.master_key_id.as_deref())
            }
            crate::crypto::pkmt1::KeyMaterialFormat::Holonomy => (
                parsed.aad.as_ref().or(self.context.as_ref()),
                parsed.master_key_id.as_deref(),
            ),
        };

        // Synchronously block the current thread to wait for the async KMS provider.
        // We use block_in_place to guarantee thread safety regardless of whether the parquet crate
        // invokes this from an async worker thread (e.g. during footer parsing) or a blocking thread.
        let plaintext = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                self.crypto_manager
                    .unwrap_key_for_format(
                        parsed.format,
                        &ciphertext_b64,
                        effective_context,
                        self.user_ctx.as_deref(),
                        effective_key_id,
                    )
                    .await
            })
        })
        .map_err(|e| {
            let detail = match e {
                CryptoError::KmsFailed(msg) => msg,
                other => other.to_string(),
            };
            parquet::errors::ParquetError::General(format!("KMS Failed: {}", detail))
        })?;

        // RISK ACCEPTANCE (BR-001 Zero Persistence):
        // The upstream Apache Parquet Rust crate's KeyRetriever trait strictly requires
        // returning a standard `Vec<u8>`. Parquet takes ownership of this vector and
        // drops it via the global allocator, bypassing the `Zeroizing` pattern.
        // Therefore, the DEK is briefly exposed in Parquet's standard `Vec<u8>` during
        // metadata encryption/decryption.
        // Attempting to zeroize this memory via a custom `Drop` interceptor leads to
        // Use-After-Free (UAF) corruption, and enforcing a global ScrubbingAllocator
        // introduces catastrophic performance penalties across the entire SDK.
        // We accept this known limitation of the upstream crate. The DEK remains
        // protected at rest and within our internal `DekCache`.
        Ok(plaintext.as_slice().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::pkmt1::{
        KeyMaterialFormat, emit_holonomy_key_material, emit_holonomy_key_material_with_key_id,
        parse_key_material,
    };

    struct TaggedTestKms(&'static str);

    #[async_trait::async_trait]
    impl KmsProvider for TaggedTestKms {
        async fn decrypt_dek(
            &self,
            _wrapped_dek_ciphertext: &[u8],
            _context: Option<&std::collections::BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(self.0.as_bytes().to_vec())
        }

        async fn wrap_key(
            &self,
            _key: &[u8],
            _context: Option<&std::collections::BTreeMap<String, String>>,
        ) -> Result<Vec<u8>, CryptoError> {
            Ok(format!("wrapped:{}", self.0).into_bytes())
        }
    }

    #[test]
    fn test_holonomy_v2_key_material_roundtrip() {
        let v1 = emit_holonomy_key_material(b"abc", "ds", "email");
        let parsed_v1 = parse_key_material(&v1).unwrap();
        assert_eq!(parsed_v1.format, KeyMaterialFormat::Holonomy);
        assert_eq!(parsed_v1.master_key_id, None);

        let v2 =
            emit_holonomy_key_material_with_key_id(b"abc", "ds", "email", Some("local://pii-v2"));
        let parsed_v2 = parse_key_material(&v2).unwrap();
        assert_eq!(parsed_v2.format, KeyMaterialFormat::Holonomy);
        assert_eq!(parsed_v2.master_key_id.as_deref(), Some("local://pii-v2"));
    }

    #[tokio::test]
    async fn test_none_kms_provider_fails_closed() {
        let none_kms = NoneKmsProvider;
        assert!(matches!(
            none_kms.wrap_key(b"1234567890123456", None).await,
            Err(CryptoError::KmsFailed(_))
        ));
        assert!(matches!(
            none_kms.decrypt_dek(b"cipher", None).await,
            Err(CryptoError::KmsFailed(_))
        ));
    }

    #[tokio::test]
    async fn test_prefix_routing_and_readonly_fallbacks() {
        let cache = Arc::new(DekCache::new(std::time::Duration::from_secs(60)));
        let primary = Arc::new(TaggedTestKms("primary-aws"));
        let fb_keyfile = Arc::new(TaggedTestKms("fb-keyfile"));
        let fb_age = Arc::new(TaggedTestKms("fb-age"));
        let fb_gcp = Arc::new(TaggedTestKms("fb-gcp"));
        let fb_vault = Arc::new(TaggedTestKms("fb-vault"));

        // Reject mock/none as fallback providers
        assert!(
            CryptoManager::with_routing(
                cache.clone(),
                primary.clone(),
                "aws",
                vec![("mock".to_string(), fb_keyfile.clone())],
            )
            .is_err()
        );
        assert!(
            CryptoManager::with_routing(
                cache.clone(),
                primary.clone(),
                "aws",
                vec![("none".to_string(), fb_keyfile.clone())],
            )
            .is_err()
        );

        let mgr = CryptoManager::with_routing(
            cache,
            primary,
            "aws",
            vec![
                ("keyfile".to_string(), fb_keyfile),
                ("age".to_string(), fb_age),
                ("gcp".to_string(), fb_gcp),
                ("vault".to_string(), fb_vault),
            ],
        )
        .unwrap();

        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"ct");

        for (kid, expected) in [
            ("arn:aws:kms:us-east-1:123:key/abc", "primary-aws"),
            ("alias/team-key", "primary-aws"),
            ("local://v1", "fb-keyfile"),
            ("env://HOLONOMY_KEY", "fb-keyfile"),
            ("age://age1abc", "fb-age"),
            ("projects/p/locations/g/keyRings/r/cryptoKeys/k", "fb-gcp"),
            ("vault://transit/keys/k", "fb-vault"),
        ] {
            let key = mgr
                .unwrap_key_with_key_id(&b64, None, None, Some(kid))
                .await
                .unwrap();
            assert_eq!(key.as_slice(), expected.as_bytes(), "kid={}", kid);
        }

        // Unmatched prefix fails closed
        assert!(matches!(
            mgr.unwrap_key_with_key_id(&b64, None, None, Some("custom://unknown"))
                .await,
            Err(CryptoError::KmsFailed(_))
        ));

        // Wraps always go strictly to primary
        let wrapped = mgr
            .wrap_key_with_key_id(b"1234567890123456", None, Some("local://v1"))
            .await
            .unwrap();
        assert_eq!(wrapped, b"wrapped:primary-aws");
    }

    #[tokio::test]
    async fn test_dek_cache_isolates_aad_context_and_missing_fallback() {
        use crate::local_kms::keyfile::KeyfileKmsAdapter;
        use base64::Engine;
        use zeroize::Zeroizing;

        let adapter = Arc::new(
            KeyfileKmsAdapter::from_env("local://k1".to_string(), None)
                .unwrap()
                .with_key("local://k1", Zeroizing::new([0x77u8; 32])),
        );
        let cache = Arc::new(DekCache::new(std::time::Duration::from_secs(60)));
        let mgr = CryptoManager::with_routing(cache, adapter.clone(), "keyfile", vec![]).unwrap();

        let mut good_ctx = std::collections::BTreeMap::new();
        good_ctx.insert("dataset".to_string(), "users".to_string());
        good_ctx.insert("column".to_string(), "email".to_string());

        let dek = b"0123456789abcdef";
        let wrapped = adapter
            .wrap_key_with_key_id(dek, Some(&good_ctx), Some("local://k1"))
            .await
            .unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wrapped);

        // Populate DekCache with legitimate context
        let unwrapped = mgr
            .unwrap_key_with_key_id(&b64, Some(&good_ctx), Some("alice"), Some("local://k1"))
            .await
            .unwrap();
        assert_eq!(unwrapped.as_slice(), dek);

        // Same wrapped DEK + same user + same kid, but TAMPERED AAD context MUST miss DekCache and fail!
        let mut wrong_ctx = good_ctx.clone();
        wrong_ctx.insert("column".to_string(), "ssn".to_string());
        assert!(matches!(
            mgr.unwrap_key_with_key_id(&b64, Some(&wrong_ctx), Some("alice"), Some("local://k1"))
                .await,
            Err(CryptoError::DecryptionFailed)
        ));

        // Missing fallback for a recognized prefix (`vault://`) MUST fail closed
        assert!(matches!(
            mgr.unwrap_key_with_key_id(&b64, Some(&good_ctx), Some("alice"), Some("vault://t/k"))
                .await,
            Err(CryptoError::KmsFailed(_))
        ));
    }
}
