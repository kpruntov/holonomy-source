use base64::Engine;
use holonomy_core::config::resolver::{resolve_configuration, validate_cache_ttl_env_vars};
use holonomy_core::config::{Configuration, KmsConfig, PolicyConfig};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::local_kms::mock_guard::GuardedMockKmsProvider;
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::policy::signer::sign_manifest;
use holonomy_core::runtime::build_kms_audit_state;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

fn ed25519_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = [42u8; 32];
    let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
    (secret, signing.verifying_key().to_bytes())
}

fn signed_envelope(secret: &[u8; 32], expires_at: &str) -> String {
    let payload = serde_json::json!({
        "version": "1.0",
        "expires_at": expires_at,
        "encryption": {
            "required_tags": ["PII"],
            "required_columns": []
        },
        "roles": {}
    })
    .to_string();
    let signature = sign_manifest(&payload, secret).unwrap();
    serde_json::to_string(&PolicyEnvelope { signature, payload }).unwrap()
}

struct CountingPolicyProvider {
    calls: AtomicUsize,
    fail: AtomicBool,
    envelope: std::sync::Mutex<String>,
}

impl PolicyProvider for CountingPolicyProvider {
    fn cache_key_for_target(&self, target: &str) -> String {
        target
            .rsplit_once('/')
            .map(|(dir, _)| dir.to_string())
            .unwrap_or_else(|| target.to_string())
    }

    fn discover_policies(&self, _target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(PolicyError::DiscoveryFailed("boom".to_string()));
        }
        Ok(vec![(
            PolicyLevel::Global,
            self.envelope.lock().unwrap().clone(),
        )])
    }
}

struct ConfigurableTestKms {
    mode: std::sync::Mutex<Result<Vec<u8>, &'static str>>,
}

#[async_trait::async_trait]
impl KmsProvider for ConfigurableTestKms {
    async fn decrypt_dek(
        &self,
        _wrapped: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        match *self.mode.lock().unwrap() {
            Ok(ref bytes) => Ok(bytes.clone()),
            Err("unavailable") => Err(CryptoError::KeyUnavailable("retired".to_string())),
            Err(_) => Err(CryptoError::KmsFailed("network timeout".to_string())),
        }
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        Ok(key.to_vec())
    }
}

#[test]
#[serial_test::serial]
fn test_cache_ttl_config_defaults_precedence_and_env_validation() {
    let default_cfg = resolve_configuration(None, None);
    assert_eq!(default_cfg.policy.cache_ttl_secs, 900);
    assert_eq!(default_cfg.kms.dek_cache_ttl_secs, 900);

    // Explicit policy.cache_ttl_secs = 0 overrides legacy cache_ttl_hours = 24.
    let zero_override = resolve_configuration(
        Some(Configuration {
            policy: Some(PolicyConfig {
                cache_ttl_secs: Some(0),
                cache_ttl_hours: Some(24),
                ..Default::default()
            }),
            kms: Some(KmsConfig {
                dek_cache_ttl_secs: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        }),
        None,
    );
    assert_eq!(zero_override.policy.cache_ttl_secs, 0);
    assert_eq!(zero_override.kms.dek_cache_ttl_secs, 0);

    // Higher-tier cache_ttl_hours clears lower-tier cache_ttl_secs.
    let toml_base = r#"
[policy]
cache_ttl_secs = 120
"#;
    let higher_hours = resolve_configuration(
        Some(Configuration {
            policy: Some(PolicyConfig {
                cache_ttl_hours: Some(2),
                ..Default::default()
            }),
            ..Default::default()
        }),
        Some(toml_base),
    );
    assert_eq!(higher_hours.policy.cache_ttl_secs, 7200);

    // Legacy cache_ttl_hours = 0 disables caching.
    let zero_hours = resolve_configuration(
        Some(Configuration {
            policy: Some(PolicyConfig {
                cache_ttl_hours: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        }),
        Some(toml_base),
    );
    assert_eq!(zero_hours.policy.cache_ttl_secs, 0);

    struct EnvCleanupGuard(&'static str);
    impl Drop for EnvCleanupGuard {
        fn drop(&mut self) {
            unsafe {
                std::env::remove_var(self.0);
            }
        }
    }

    // Invalid env vars fail closed.
    unsafe {
        std::env::set_var("HOLONOMY_POLICY_CACHE_TTL_SECS", "not_a_number");
    }
    let policy_guard = EnvCleanupGuard("HOLONOMY_POLICY_CACHE_TTL_SECS");
    assert!(validate_cache_ttl_env_vars().is_err());
    drop(policy_guard);
    unsafe {
        std::env::set_var("HOLONOMY_DEK_CACHE_TTL_SECS", "-5");
    }
    let dek_guard = EnvCleanupGuard("HOLONOMY_DEK_CACHE_TTL_SECS");
    assert!(validate_cache_ttl_env_vars().is_err());
    drop(dek_guard);
    assert!(validate_cache_ttl_env_vars().is_ok());
}

#[test]
fn test_policy_cache_reuses_canonical_key_checks_expiry_and_skips_errors() {
    let (sk, pk) = ed25519_keypair();
    let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let provider = Arc::new(CountingPolicyProvider {
        calls: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        envelope: std::sync::Mutex::new(signed_envelope(&sk, &future)),
    });

    let pm = PolicyManager::with_public_key(provider.clone(), pk).with_cache_ttl_secs(900);
    // Two distinct files in same directory share one cached fetch.
    let _ = pm
        .resolve_cached_policy_stack("s3://bkt/analytics/part-1.parquet")
        .unwrap();
    let _ = pm
        .resolve_cached_policy_stack("s3://bkt/analytics/part-2.parquet")
        .unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

    // ttl=0 disables caching.
    let uncached = PolicyManager::with_public_key(provider.clone(), pk).with_cache_ttl_secs(0);
    let _ = uncached
        .resolve_cached_policy_stack("s3://bkt/analytics/part-1.parquet")
        .unwrap();
    let _ = uncached
        .resolve_cached_policy_stack("s3://bkt/analytics/part-2.parquet")
        .unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);

    // Failed fetches are never cached.
    let fail_provider = Arc::new(CountingPolicyProvider {
        calls: AtomicUsize::new(0),
        fail: AtomicBool::new(true),
        envelope: std::sync::Mutex::new(signed_envelope(&sk, &future)),
    });
    let pm_err = PolicyManager::with_public_key(fail_provider.clone(), pk).with_cache_ttl_secs(900);
    assert!(
        pm_err
            .resolve_cached_policy_stack("s3://bkt/x/a.parquet")
            .is_err()
    );
    assert!(
        pm_err
            .resolve_cached_policy_stack("s3://bkt/x/a.parquet")
            .is_err()
    );
    assert_eq!(fail_provider.calls.load(Ordering::SeqCst), 2);

    // Live expires_at check evicts expired entry immediately without waiting for cache TTL.
    let short_exp = (chrono::Utc::now() + chrono::Duration::milliseconds(150)).to_rfc3339();
    let exp_provider = Arc::new(CountingPolicyProvider {
        calls: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        envelope: std::sync::Mutex::new(signed_envelope(&sk, &short_exp)),
    });
    let pm_exp = PolicyManager::with_public_key(exp_provider.clone(), pk).with_cache_ttl_secs(900);
    assert!(
        pm_exp
            .resolve_cached_policy_stack("s3://bkt/y/a.parquet")
            .is_ok()
    );
    std::thread::sleep(Duration::from_millis(220));
    let err = pm_exp
        .resolve_cached_policy_stack("s3://bkt/y/a.parquet")
        .unwrap_err();
    assert!(matches!(err, PolicyError::ExpiredPolicy(_)));
    assert_eq!(exp_provider.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn test_write_dek_cache_reuses_under_mock_kms_and_ttl_zero_short_circuits() {
    let mock = Arc::new(GuardedMockKmsProvider::new(None));
    let cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            mock.clone(),
            "mock",
            vec![],
            900,
        )
        .unwrap(),
    );

    // Two distinct file:// partition URIs share one table-scoped write DEK under mock KMS.
    let d1 = PmeEncryptor::generate_or_get_dek_for_format_with_target(
        &cm,
        "orders",
        "analytics",
        "email",
        "alice",
        KeyMaterialFormat::Holonomy,
        Some("mock-key"),
        Some("file:///tmp/orders/dt=2026-01-01/part-1.parquet"),
    )
    .await
    .unwrap();
    let d2 = PmeEncryptor::generate_or_get_dek_for_format_with_target(
        &cm,
        "orders",
        "analytics",
        "email",
        "alice",
        KeyMaterialFormat::Holonomy,
        Some("mock-key"),
        Some("file:///tmp/orders/dt=2026-01-02/part-2.parquet"),
    )
    .await
    .unwrap();
    assert_eq!(d1.plaintext.as_slice(), d2.plaintext.as_slice());

    let stats = cm.kms_stats();
    assert_eq!(stats.wrap_calls, 1);
    assert_eq!(stats.write_cache_misses, 1);
    assert_eq!(stats.write_cache_hits, 1);

    // Non-localhost target is still rejected BEFORE cache lookup.
    assert!(
        PmeEncryptor::generate_or_get_dek_for_format_with_target(
            &cm,
            "orders",
            "analytics",
            "email",
            "alice",
            KeyMaterialFormat::Holonomy,
            Some("mock-key"),
            Some("s3://prod-bucket/orders/part-3.parquet"),
        )
        .await
        .is_err()
    );

    cm.reset_kms_stats();
    let reset = cm.kms_stats();
    assert_eq!(reset.wrap_calls, 0);
    assert_eq!(reset.write_cache_hits, 0);

    // ttl=0 disables caching on both read and write DEK caches.
    let cm_zero = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::ZERO)),
            mock,
            "mock",
            vec![],
            0,
        )
        .unwrap(),
    );
    let _ = PmeEncryptor::generate_or_get_dek_for_format_with_target(
        &cm_zero,
        "orders",
        "analytics",
        "email",
        "alice",
        KeyMaterialFormat::Holonomy,
        Some("mock-key"),
        Some("file:///tmp/orders/part-1.parquet"),
    )
    .await
    .unwrap();
    let _ = PmeEncryptor::generate_or_get_dek_for_format_with_target(
        &cm_zero,
        "orders",
        "analytics",
        "email",
        "alice",
        KeyMaterialFormat::Holonomy,
        Some("mock-key"),
        Some("file:///tmp/orders/part-2.parquet"),
    )
    .await
    .unwrap();
    let zero_stats = cm_zero.kms_stats();
    assert_eq!(zero_stats.wrap_calls, 2);
    assert_eq!(zero_stats.write_cache_hits, 0);
    assert_eq!(zero_stats.write_cache_misses, 2);
}

#[tokio::test]
async fn test_probe_key_unavailability_clears_cache_and_distinguishes_errors() {
    let kms = Arc::new(ConfigurableTestKms {
        mode: std::sync::Mutex::new(Ok(vec![7u8; 16])),
    });
    let cm = CryptoManager::new(
        Arc::new(DekCache::new(Duration::from_secs(900))),
        kms.clone(),
    );
    let wrapped_b64 = base64::engine::general_purpose::STANDARD.encode(b"opaque");

    // Warm the cache first.
    let _ = cm
        .unwrap_key_for_format(
            KeyMaterialFormat::Holonomy,
            &wrapped_b64,
            None,
            Some("u"),
            None,
        )
        .await
        .unwrap();
    let _ = cm
        .unwrap_key_for_format(
            KeyMaterialFormat::Holonomy,
            &wrapped_b64,
            None,
            Some("u"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(cm.kms_stats().read_cache_hits, 1);

    // Still active key returns Ok(()) (does not attest erasure).
    assert!(
        cm.probe_key_unavailability(KeyMaterialFormat::Holonomy, &wrapped_b64, None, None)
            .await
            .is_ok()
    );

    // Retired key returns KeyUnavailable even though cache was warm before probe.
    *kms.mode.lock().unwrap() = Err("unavailable");
    let err = cm
        .probe_key_unavailability(KeyMaterialFormat::Holonomy, &wrapped_b64, None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, CryptoError::KeyUnavailable(_)));

    // Inconclusive transport error stays KmsFailed.
    *kms.mode.lock().unwrap() = Err("timeout");
    let err2 = cm
        .probe_key_unavailability(KeyMaterialFormat::Holonomy, &wrapped_b64, None, None)
        .await
        .unwrap_err();
    assert!(matches!(err2, CryptoError::KmsFailed(_)));
}

#[test]
#[serial_test::serial]
fn test_build_kms_audit_state_works_without_policy_bucket() {
    let cfg = resolve_configuration(
        Some(Configuration {
            kms: Some(KmsConfig {
                provider: Some("mock".to_string()),
                ..Default::default()
            }),
            policy: Some(PolicyConfig {
                central_bucket: Some(String::new()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        None,
    );
    let state = build_kms_audit_state(&cfg).unwrap();
    assert_eq!(state.kms_provider_name, "mock");
    assert_eq!(state.flush_audit().unwrap(), 0);
}
