use holonomy_core::manager::governance_manager::SchemaRegistryProvider;
use holonomy_core::manager::policy_manager::{PolicyError, PolicyProvider};
use holonomy_core::policy::local_provider::LocalPolicyProvider;
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::policy::signer::sign_manifest;
use holonomy_core::schema::local_registry::LocalSchemaRegistryProvider;
use std::fs;
use tempfile::tempdir;

#[test]
fn test_local_schema_registry_round_trip_and_table_resolution() {
    let dir = tempdir().unwrap();
    let uri = format!("file://{}/contracts", dir.path().display());
    let registry = LocalSchemaRegistryProvider::from_uri(&uri).unwrap();

    let contract = r#"{
        "name": "users_contract",
        "version": "1.0.0",
        "columns": [
            {"name": "email", "type": "Utf8", "required": true, "tags": ["pii"]}
        ]
    }"#;

    let written = registry
        .publish_contract("file:///data/users.parquet", contract)
        .unwrap();
    assert!(written.is_file());

    let loaded = registry
        .resolve_contract("file:///data/users.parquet")
        .unwrap();
    assert!(loaded.contains("users_contract"));

    registry
        .publish_contract("iceberg://db.users", contract)
        .unwrap();
    let table_loaded = registry
        .resolve_table_contract("db.users", Some("file:///warehouse/db/users"))
        .unwrap();
    assert!(table_loaded.contains("users_contract"));

    assert!(
        registry
            .publish_contract("file:///bad", "{not-json")
            .is_err()
    );
}

#[test]
fn test_local_policy_provider_strict_signed_hierarchy() {
    let dir = tempdir().unwrap();
    let private_key = [7u8; 32];
    let payload = r#"{"version":"1.0","principals":{}}"#;
    let sig = sign_manifest(payload, &private_key).unwrap();
    let envelope = serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: payload.to_string(),
    })
    .unwrap();

    // Missing global policy fails closed
    let provider = LocalPolicyProvider::new_strict_signed(dir.path().to_path_buf());
    assert!(matches!(
        provider.discover_policies("s3://bucket/sales/2026/data.parquet"),
        Err(PolicyError::DiscoveryFailed(_))
    ));

    // Write Global, Domain, and Local signed envelopes
    fs::write(dir.path().join("holonomy_master_policy.json"), &envelope).unwrap();
    fs::create_dir_all(dir.path().join("sales/2026")).unwrap();
    fs::write(dir.path().join("sales/holonomy_policy.json"), &envelope).unwrap();
    fs::write(
        dir.path().join("sales/2026/holonomy_policy.json"),
        &envelope,
    )
    .unwrap();

    let found = provider
        .discover_policies("s3://bucket/sales/2026/data.parquet")
        .unwrap();
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].0, PolicyLevel::Global);
    assert_eq!(found[1].0, PolicyLevel::Domain);
    assert_eq!(found[2].0, PolicyLevel::Local);

    // Raw unsigned manifest rejected in strict signed mode
    fs::write(dir.path().join("sales/2026/holonomy_policy.json"), payload).unwrap();
    assert_eq!(
        provider.discover_policies("s3://bucket/sales/2026/data.parquet"),
        Err(PolicyError::InvalidSignature)
    );
}

#[test]
fn test_local_policy_provider_explicit_unsigned_guardrail() {
    let dir = tempdir().unwrap();
    let raw_manifest =
        r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#;
    fs::write(dir.path().join("holonomy_master_policy.json"), raw_manifest).unwrap();
    fs::create_dir_all(dir.path().join("analytics")).unwrap();
    fs::write(
        dir.path().join("analytics/holonomy_policy.json"),
        raw_manifest,
    )
    .unwrap();

    let provider = LocalPolicyProvider::from_uri_explicit_unsigned(&format!(
        "file://{}",
        dir.path().display()
    ))
    .unwrap();
    let found = provider
        .discover_policies("file:///analytics/events.parquet")
        .unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].0, PolicyLevel::Global);
    assert_eq!(found[1].0, PolicyLevel::Domain);
    let parsed: PolicyEnvelope = serde_json::from_str(&found[0].1).unwrap();
    assert!(parsed.signature.is_empty());
    assert!(parsed.payload.contains("guardrail_only"));

    // Unsigned mode='required' and omitted encryption MUST fail closed in ExplicitUnsignedGuardrail
    let req_manifest =
        r#"{"version":"1.0","principals":{},"encryption":{"required_tags":["pii"]}}"#;
    fs::write(dir.path().join("holonomy_master_policy.json"), req_manifest).unwrap();
    assert_eq!(
        provider.discover_policies("file:///analytics/events.parquet"),
        Err(PolicyError::InvalidSignature)
    );

    let omitted_manifest = r#"{"version":"1.0","principals":{}}"#;
    fs::write(
        dir.path().join("holonomy_master_policy.json"),
        omitted_manifest,
    )
    .unwrap();
    assert_eq!(
        provider.discover_policies("file:///analytics/events.parquet"),
        Err(PolicyError::InvalidSignature)
    );

    // Non-file:// URI rejected by both providers
    assert!(LocalPolicyProvider::from_uri_strict_signed("s3://bucket/policies").is_err());
    assert!(LocalPolicyProvider::from_uri_explicit_unsigned("https://evil.com/policies").is_err());
    assert!(LocalSchemaRegistryProvider::from_uri("s3://bucket/contracts").is_err());
}

#[test]
fn test_local_policy_traversal_symlink_scheme_and_empty_sig() {
    use ed25519_dalek::SigningKey;
    use holonomy_core::manager::policy_manager::PolicyManager;
    use std::sync::Arc;

    let root = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[19u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let payload = r#"{"version":"1.0","principals":{},"encryption":{"mode":"guardrail_only"}}"#;
    let sig = sign_manifest(payload, &sk.to_bytes()).unwrap();
    let signed_env = serde_json::to_string(&PolicyEnvelope {
        signature: sig,
        payload: payload.to_string(),
    })
    .unwrap();

    fs::write(root.path().join("holonomy_master_policy.json"), &signed_env).unwrap();
    fs::create_dir_all(root.path().join("my domain/sub")).unwrap();
    fs::write(
        root.path().join("my domain/holonomy_policy.json"),
        &signed_env,
    )
    .unwrap();

    let provider = Arc::new(LocalPolicyProvider::new_strict_signed(
        root.path().to_path_buf(),
    ));
    let mgr = PolicyManager::with_public_key(provider.clone(), pk);

    // Percent-encoded file://localhost URI resolves domain layer cleanly and verifies signature
    let found = provider
        .discover_policies("FILE://localhost/my%20domain/sub/data.parquet")
        .unwrap();
    assert_eq!(found.len(), 2);
    assert!(mgr.verify_signatures(&found).is_ok());

    // s3a:// scheme normalized properly
    let found_s3a = provider
        .discover_policies("s3a://bucket/my domain/sub/data.parquet")
        .unwrap();
    assert_eq!(found_s3a.len(), 2);

    // Traversal target rejected
    assert!(matches!(
        provider.discover_policies("s3://bucket/../../etc/passwd"),
        Err(PolicyError::DiscoveryFailed(_))
    ));

    // Empty signature rejected in StrictSigned
    let empty_sig_env = serde_json::to_string(&PolicyEnvelope {
        signature: String::new(),
        payload: payload.to_string(),
    })
    .unwrap();
    fs::write(
        root.path().join("my domain/holonomy_policy.json"),
        &empty_sig_env,
    )
    .unwrap();
    assert_eq!(
        provider.discover_policies("s3://bucket/my domain/sub/data.parquet"),
        Err(PolicyError::InvalidSignature)
    );

    // Symlink escape and dangling symlink fail closed (Unix)
    #[cfg(unix)]
    {
        let secret = outside.path().join("escape.json");
        fs::write(&secret, &signed_env).unwrap();
        let escape_dir = root.path().join("escape");
        fs::create_dir_all(&escape_dir).unwrap();
        std::os::unix::fs::symlink(&secret, escape_dir.join("holonomy_policy.json")).unwrap();
        assert!(matches!(
            provider.discover_policies("s3://bucket/escape/data.parquet"),
            Err(PolicyError::DiscoveryFailed(_))
        ));

        let dangling_dir = root.path().join("dangling");
        fs::create_dir_all(&dangling_dir).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("nonexistent.json"),
            dangling_dir.join("holonomy_policy.json"),
        )
        .unwrap();
        assert!(matches!(
            provider.discover_policies("s3://bucket/dangling/data.parquet"),
            Err(PolicyError::DiscoveryFailed(_))
        ));
    }
}

#[test]
fn test_local_schema_registry_normalization_and_long_uri() {
    let dir = tempdir().unwrap();
    let registry = LocalSchemaRegistryProvider::new(dir.path().to_path_buf());
    let contract = r#"{
        "name": "norm_contract",
        "version": "1.0.0",
        "columns": [{"name": "id", "type": "Int64", "required": true}]
    }"#;

    registry
        .publish_contract("file:///tmp/my%20dir/data.parquet/", contract)
        .unwrap();
    assert!(
        registry
            .resolve_contract("/tmp/my dir/data.parquet")
            .is_some()
    );

    let long_target = format!("file:///warehouse/{}/table.parquet", "segment_".repeat(40));
    registry.publish_contract(&long_target, contract).unwrap();
    assert!(registry.resolve_contract(&long_target).is_some());
}
