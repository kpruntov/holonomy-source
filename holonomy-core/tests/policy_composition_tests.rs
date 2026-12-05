// @trace TASK-114
// @trace TASK-065
mod common;
use common::MockPolicyProvider;
// @trace TASK-035
use holonomy_core::manager::policy_manager::PolicyManager;
use holonomy_core::policy::manifest::PolicyLevel;

#[test]
fn test_policy_composition_precedence() {
    let global_manifest = r#"{
        "version": "1.0",
        "signature": "global_sig",
        "roles": {
            "analyst": {
                "column_masks": {
                    "ssn": "HASH"
                },
                "tag_masks": {
                    "pii": "REDACT",
                    "sensitive": "HASH"
                }
            }
        }
    }"#;

    let domain_manifest = r#"{
        "version": "1.0",
        "signature": "domain_sig",
        "roles": {
            "analyst": {
                "column_masks": {
                    "email": "NULL"
                },
                "tag_masks": {
                    "pii": "NULL",
                    "pci": "HASH"
                }
            }
        }
    }"#;

    let local_manifest = r#"{
        "version": "1.0",
        "signature": "local_sig",
        "roles": {
            "analyst": {
                "column_masks": {
                    "ssn": "PLAINTEXT"
                },
                "tag_masks": {
                    "pii": "PLAINTEXT",
                    "phi": "REDACT"
                }
            }
        }
    }"#;

    let policies = vec![
        (
            PolicyLevel::Local,
            serde_json::to_string(&serde_json::json!({
                "signature": "local_sig",
                "payload": local_manifest
            }))
            .unwrap(),
        ),
        (
            PolicyLevel::Domain,
            serde_json::to_string(&serde_json::json!({
                "signature": "domain_sig",
                "payload": domain_manifest
            }))
            .unwrap(),
        ),
        (
            PolicyLevel::Global,
            serde_json::to_string(&serde_json::json!({
                "signature": "global_sig",
                "payload": global_manifest
            }))
            .unwrap(),
        ),
    ];

    let manager =
        PolicyManager::new_dangerously_allow_unsigned(std::sync::Arc::new(MockPolicyProvider));
    let merged = manager.merge_layers(&policies).expect("Merging failed");

    let analyst_role = merged
        .principals
        .get("analyst")
        .expect("Missing analyst role");

    // SSN should be HASH (Global wins over Local)
    assert_eq!(analyst_role.column_masks.get("ssn").unwrap(), "HASH");

    // Email should be NULL (Domain wins as it's the only one defining it)
    assert_eq!(analyst_role.column_masks.get("email").unwrap(), "NULL");

    // PII tag mask should be REDACT (Global wins over Domain and Local)
    assert_eq!(analyst_role.tag_masks.get("pii").unwrap(), "REDACT");

    // PCI tag mask should be HASH (Domain wins over Local)
    assert_eq!(analyst_role.tag_masks.get("pci").unwrap(), "HASH");

    // PHI tag mask should be REDACT (Local wins as it's the only one defining it)
    assert_eq!(analyst_role.tag_masks.get("phi").unwrap(), "REDACT");
}

fn sign_test_envelope(payload: &str, signing_key: &ed25519_dalek::SigningKey) -> String {
    let sig = holonomy_core::policy::signer::sign_manifest(payload, &signing_key.to_bytes())
        .expect("signing should succeed");
    serde_json::to_string(&serde_json::json!({
        "signature": sig,
        "payload": payload
    }))
    .unwrap()
}

#[test]
fn test_signed_expired_policy_rejected_against_rollback() {
    use ed25519_dalek::SigningKey;
    use holonomy_core::manager::policy_manager::PolicyError;
    use rand_core::OsRng;

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let pub_key = signing_key.verifying_key().to_bytes();

    let manager = PolicyManager::with_public_key(std::sync::Arc::new(MockPolicyProvider), pub_key);

    // 1. Valid future expires_at passes
    let future_payload = serde_json::json!({
        "version": "1.0",
        "expires_at": "2099-01-01T00:00:00Z",
        "roles": {}
    })
    .to_string();
    let future_env = sign_test_envelope(&future_payload, &signing_key);
    let ok_res = manager.merge_layers(&[(PolicyLevel::Global, future_env)]);
    assert!(
        ok_res.is_ok(),
        "Expected future policy to succeed: {:?}",
        ok_res
    );

    // 2. Signed expired policy is rejected against rollback replay
    let expired_payload = serde_json::json!({
        "version": "1.0",
        "expires_at": "2020-01-01T00:00:00Z",
        "roles": {}
    })
    .to_string();
    let expired_env = sign_test_envelope(&expired_payload, &signing_key);
    let expired_res = manager.merge_layers(&[(PolicyLevel::Global, expired_env)]);
    assert!(
        matches!(expired_res, Err(PolicyError::ExpiredPolicy(ref ts)) if ts == "2020-01-01T00:00:00Z"),
        "Expected ExpiredPolicy, got: {:?}",
        expired_res
    );

    // 3. Extending expires_at without re-signing fails Ed25519 verification
    let mut parsed: serde_json::Value =
        serde_json::from_str(&sign_test_envelope(&expired_payload, &signing_key)).unwrap();
    parsed["payload"] = serde_json::Value::String(future_payload);
    let tampered_env = serde_json::to_string(&parsed).unwrap();
    let tampered_res = manager.merge_layers(&[(PolicyLevel::Global, tampered_env)]);
    assert!(
        matches!(tampered_res, Err(PolicyError::InvalidSignature)),
        "Expected InvalidSignature on tampered expires_at, got: {:?}",
        tampered_res
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_s3_multi_layer_policy_discovery_and_composition() {
    use ed25519_dalek::SigningKey;
    use holonomy_core::manager::policy_manager::PolicyProvider;
    use holonomy_core::policy::s3_provider::S3PolicyProvider;
    use rand_core::OsRng;

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let pub_key = signing_key.verifying_key().to_bytes();

    let global_env = sign_test_envelope(
        &serde_json::json!({
            "version": "1.0",
            "expires_at": "2099-01-01T00:00:00Z",
            "roles": {
                "analyst": {
                    "column_masks": { "ssn": "HASH" },
                    "tag_masks": { "pii": "REDACT" }
                }
            }
        })
        .to_string(),
        &signing_key,
    );

    let domain_env = sign_test_envelope(
        &serde_json::json!({
            "version": "1.0",
            "roles": {
                "analyst": {
                    "column_masks": { "email": "NULL" },
                    "tag_masks": { "pii": "PLAINTEXT", "pci": "HASH" }
                }
            }
        })
        .to_string(),
        &signing_key,
    );

    let local_env = sign_test_envelope(
        &serde_json::json!({
            "version": "1.0",
            "roles": {
                "analyst": {
                    "column_masks": { "ssn": "PLAINTEXT", "city": "REDACT" },
                    "tag_masks": { "phi": "REDACT" }
                }
            }
        })
        .to_string(),
        &signing_key,
    );

    let mut server = mockito::Server::new_async().await;
    let global_mock = server
        .mock("GET", "/policy-bucket/holonomy_master_policy.json")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_body(global_env)
        .create_async()
        .await;
    let domain_mock = server
        .mock("GET", "/policy-bucket/finance/holonomy_policy.json")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_body(domain_env)
        .create_async()
        .await;
    let local_mock = server
        .mock(
            "GET",
            "/policy-bucket/finance/transactions/holonomy_policy.json",
        )
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_body(local_env)
        .create_async()
        .await;

    // Missing optional layers for marketing/events must 404 gracefully
    let missing_domain_mock = server
        .mock("GET", "/policy-bucket/marketing/holonomy_policy.json")
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;

    let sdk_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .endpoint_url(server.url())
        .region(aws_config::Region::new("us-east-1"))
        .credentials_provider(aws_credential_types::Credentials::new(
            "test", "test", None, None, "mock",
        ))
        .load()
        .await;
    let s3_client = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&sdk_config)
            .force_path_style(true)
            .build(),
    );

    let provider = std::sync::Arc::new(S3PolicyProvider::from_client(
        "policy-bucket".to_string(),
        s3_client,
    ));

    let discovered = provider
        .discover_policies("s3://lake/finance/transactions/part-0.parquet")
        .expect("Multi-layer discovery should succeed");
    assert_eq!(discovered.len(), 3);
    assert_eq!(discovered[0].0, PolicyLevel::Global);
    assert_eq!(discovered[1].0, PolicyLevel::Domain);
    assert_eq!(discovered[2].0, PolicyLevel::Local);

    let manager = PolicyManager::with_public_key(provider.clone(), pub_key);
    let merged = manager
        .merge_layers(&discovered)
        .expect("Signature verification and merge should succeed");
    let analyst = merged.principals.get("analyst").unwrap();
    assert_eq!(analyst.column_masks.get("ssn").unwrap(), "HASH"); // Global > Local
    assert_eq!(analyst.column_masks.get("email").unwrap(), "NULL"); // Domain
    assert_eq!(analyst.column_masks.get("city").unwrap(), "REDACT"); // Local fallback
    assert_eq!(analyst.tag_masks.get("pii").unwrap(), "REDACT"); // Global > Domain
    assert_eq!(analyst.tag_masks.get("pci").unwrap(), "HASH"); // Domain
    assert_eq!(analyst.tag_masks.get("phi").unwrap(), "REDACT"); // Local

    global_mock.assert_async().await;
    domain_mock.assert_async().await;
    local_mock.assert_async().await;

    // Optional missing layers should fall back cleanly to Global only
    let marketing_discovered = provider
        .discover_policies("s3://lake/marketing/events.parquet")
        .expect("Discovery with absent domain policy should still succeed");
    assert_eq!(marketing_discovered.len(), 1);
    assert_eq!(marketing_discovered[0].0, PolicyLevel::Global);
    missing_domain_mock.assert_async().await;
}
