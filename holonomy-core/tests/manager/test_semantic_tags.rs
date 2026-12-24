use holonomy_core::linter::validator::DataContract;
use holonomy_core::manager::policy_manager::{PolicyError, PolicyManager, PolicyProvider};
use holonomy_core::policy::manifest::{EncryptionBlock, PolicyLevel, PolicyManifest};
use std::sync::Arc;

struct MockPolicyProvider;
impl PolicyProvider for MockPolicyProvider {
    fn discover_policies(&self, _target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        Ok(vec![])
    }
}

// @trace TASK-071
#[test]
fn test_semantic_tag_resolution() {
    let provider = Arc::new(MockPolicyProvider);
    let manager = PolicyManager::new_dangerously_allow_unsigned(provider);

    let contract_json = r#"{
        "name": "EmployeeData",
        "version": "1.0",
        "columns": [
            {
                "name": "employee_id",
                "type": "int32",
                "required": true
            },
            {
                "name": "social_security",
                "type": "string",
                "required": true,
                "tags": ["PII.ssn"]
            },
            {
                "name": "public_bio",
                "type": "string",
                "required": false,
                "tags": ["public"]
            },
            {
                "name": "health_record",
                "type": "string",
                "required": false,
                "tags": ["PHI.medical"]
            },
            {
                "name": "credit_card",
                "type": "string",
                "required": false
            },
            {
                "name": "my_secret_code",
                "type": "string",
                "required": false
            }
        ]
    }"#;

    let contract: DataContract = serde_json::from_str(contract_json).unwrap();
    let policy = PolicyManifest {
        version: "1.0".to_string(),
        expires_at: None,
        principals: std::collections::HashMap::new(),
        encryption: Some(EncryptionBlock {
            required_tags: vec!["pii.ssn".to_string(), "phi.medical".to_string()],
            required_columns: vec!["credit_card".to_string(), "secret".to_string()],
            excluded_columns: vec![],
            ..Default::default()
        }),
        purpose_bindings: None,
        ..Default::default()
    };

    let cols_to_encrypt = manager.resolve_columns_to_encrypt(&contract, &policy);

    assert!(cols_to_encrypt.contains(&"social_security".to_string()));
    assert!(cols_to_encrypt.contains(&"health_record".to_string()));
    assert!(cols_to_encrypt.contains(&"credit_card".to_string())); // explicit column
    assert!(cols_to_encrypt.contains(&"my_secret_code".to_string())); // explicit column fallback via regex replacement
    assert!(!cols_to_encrypt.contains(&"employee_id".to_string())); // not sensitive
    assert!(!cols_to_encrypt.contains(&"public_bio".to_string())); // not sensitive
}

#[test]
fn test_explicit_encryption_exclusions_override_tags_and_names() {
    use arrow::array::{Array, StringArray};
    use holonomy_core::auth::jwt_validator::UserContext;
    use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
    use std::collections::HashMap;

    struct DummyRegistry;
    impl SchemaRegistryProvider for DummyRegistry {
        fn resolve_contract(&self, _target: &str) -> Option<String> {
            None
        }
    }

    let provider = Arc::new(MockPolicyProvider);
    let policy_manager = PolicyManager::new_dangerously_allow_unsigned(provider);
    let gov_manager = GovernanceManager::new(Arc::new(DummyRegistry));

    let contract_json = r#"{
        "name": "ExcludedPii",
        "version": "1.0",
        "columns": [
            {
                "name": "public_email",
                "type": "string",
                "required": true,
                "tags": ["pii"]
            },
            {
                "name": "private_ssn",
                "type": "string",
                "required": true,
                "tags": ["pii"]
            }
        ]
    }"#;

    let contract: DataContract = serde_json::from_str(contract_json).unwrap();
    let global_policy = PolicyManifest {
        version: "1.0".to_string(),
        expires_at: None,
        principals: HashMap::new(),
        encryption: Some(EncryptionBlock {
            required_tags: vec!["pii".to_string()],
            required_columns: vec!["email".to_string(), "ssn".to_string()],
            excluded_columns: vec![],
            ..Default::default()
        }),
        purpose_bindings: None,
        ..Default::default()
    };

    let local_override = PolicyManifest {
        version: "1.0".to_string(),
        expires_at: None,
        principals: HashMap::new(),
        encryption: Some(EncryptionBlock {
            required_tags: vec![],
            required_columns: vec![],
            excluded_columns: vec!["public_email".to_string()],
            ..Default::default()
        }),
        purpose_bindings: None,
        ..Default::default()
    };

    let merged = global_policy.merge(local_override);

    let cols_to_encrypt = policy_manager.resolve_columns_to_encrypt(&contract, &merged);
    assert!(
        !cols_to_encrypt.contains(&"public_email".to_string()),
        "Explicitly excluded column must not be selected for encryption even if tags/name match"
    );
    assert!(cols_to_encrypt.contains(&"private_ssn".to_string()));

    let user_ctx = UserContext {
        sub: Some("user-1".to_string()),
        client_id: None,
        email: None,
        principals: vec![],
        extra: HashMap::new(),
        ..Default::default()
    };
    let plaintext_arr = Arc::new(StringArray::from(vec!["a@example.com"])) as Arc<dyn Array>;

    // Plaintext read succeeds for excluded column without triggering DataLeakPrevented
    let excluded_read = gov_manager.apply_rls(
        plaintext_arr.clone(),
        &user_ctx,
        &merged,
        "public_email",
        None,
        None,
        None,
        false,
        &["pii".to_string()],
    );
    assert!(
        excluded_read.is_ok(),
        "Excluded column should allow plaintext read without DataLeakPrevented: {:?}",
        excluded_read.err()
    );

    // Non-excluded sensitive column in plaintext must still fail closed
    let leak_read = gov_manager.apply_rls(
        plaintext_arr,
        &user_ctx,
        &merged,
        "private_ssn",
        None,
        None,
        None,
        false,
        &["pii".to_string()],
    );
    assert!(
        leak_read.is_err(),
        "Non-excluded sensitive column in plaintext must still raise DataLeakPrevented"
    );
}
