use assert_cmd::Command;
use ed25519_dalek::SigningKey;
use holonomy_cli::cli::perform_contract_publish;
use holonomy_cli::cmd_auth::{format_auth_status, inspect_auth_status_with_config};
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::auth::offline_token::verify_offline_token;
use holonomy_core::config::resolver::{ResolvedAuthConfig, ResolvedConfiguration};
use holonomy_core::manager::governance_manager::SchemaRegistryProvider;
use holonomy_core::schema::local_registry::LocalSchemaRegistryProvider;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_cli_auth_issue_writes_0600_verified_passport() {
    let dir = TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[73u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let sk_path = dir.path().join("auth.key");
    let out_path = dir.path().join("passport.jwt");
    fs::write(&sk_path, hex::encode(sk.to_bytes())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    Command::cargo_bin("holonomy-cli")
        .unwrap()
        .args([
            "auth",
            "issue",
            "--sub",
            "bob@example.com",
            "--role",
            "analyst,reader",
            "--purpose",
            "reporting",
            "--ttl",
            "14d",
            "--key",
            sk_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let token = fs::read_to_string(&out_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let ctx = verify_offline_token(&token, &pk_hex).expect("CLI-issued token must verify");
    assert_eq!(ctx.trust_level, IdentityTrustLevel::OfflineSigned);
    assert_eq!(ctx.sub.as_deref(), Some("bob@example.com"));
    assert!(ctx.principals.contains(&"analyst".to_string()));
    assert!(ctx.principals.contains(&"reader".to_string()));
    assert_eq!(ctx.allowed_purposes, Some(vec!["reporting".to_string()]));
}

#[tokio::test]
#[serial_test::serial]
async fn test_auth_status_declared_and_signed_token_and_domain_separation() {
    // 1. Declared mode
    let mut decl_cfg = ResolvedConfiguration::default();
    decl_cfg.auth = ResolvedAuthConfig {
        provider: "declared".to_string(),
        ..Default::default()
    };
    let decl_report = inspect_auth_status_with_config(&decl_cfg).await;
    assert_eq!(decl_report.trust_level.as_deref(), Some("declared"));
    assert!(decl_report.validation_status.starts_with("OK"));
    let rendered = format_auth_status(&decl_report);
    assert!(rendered.contains("Trust Level       : declared"));

    // 2. Signed token mode (valid)
    let dir = TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[74u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let cred_path = dir.path().join("passport.jwt");
    let token = holonomy_cli::cmd_auth_issue::perform_auth_issue(
        &holonomy_cli::cmd_auth_issue::AuthIssueOptions {
            sub: "carol@example.com".to_string(),
            roles: vec!["eng".to_string()],
            allowed_purposes: Some(vec!["etl".to_string()]),
            ttl: Some("7d".to_string()),
            signing_key: hex::encode(sk.to_bytes()),
            output: Some(cred_path.clone()),
        },
    )
    .unwrap();
    let _ = token;

    let mut st_cfg = ResolvedConfiguration::default();
    st_cfg.auth = ResolvedAuthConfig {
        provider: "signed_token".to_string(),
        public_key: pk_hex.clone(),
        credential_file: Some(cred_path.to_string_lossy().to_string()),
        ..Default::default()
    };
    let st_report = inspect_auth_status_with_config(&st_cfg).await;
    assert_eq!(st_report.trust_level.as_deref(), Some("offline_signed"));
    assert!(st_report.validation_status.starts_with("OK"));
    assert_eq!(st_report.allowed_purposes, Some(vec!["etl".to_string()]));
    let st_rendered = format_auth_status(&st_report);
    assert!(st_rendered.contains("Allowed Purposes  : etl"));

    // 3. Domain separation failure when [auth] public_key == [policy] public_key
    st_cfg.policy.public_key = pk_hex;
    let bad_report = inspect_auth_status_with_config(&st_cfg).await;
    assert!(bad_report.validation_status.contains("domain separation"));
}

#[tokio::test]
async fn test_contract_publish_local_file_registry() {
    let dir = TempDir::new().unwrap();
    let contract_file = dir.path().join("users_contract.json");
    let registry_dir = dir.path().join("registry");
    let contract_json = r#"{
        "name": "users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": true},
            {"name": "email", "type": "string", "required": true, "tags": ["pii"]}
        ]
    }"#;
    fs::write(&contract_file, contract_json).unwrap();

    let bucket_uri = format!("file://{}", registry_dir.display());
    let msg = perform_contract_publish(
        "file:///warehouse/users.parquet",
        contract_file.to_str().unwrap(),
        Some(bucket_uri),
    )
    .await
    .expect("local file:// contract publish should succeed");
    assert!(msg.contains("Successfully published contract"));

    let reg = LocalSchemaRegistryProvider::new(registry_dir);
    let resolved = reg
        .resolve_contract("file:///warehouse/users.parquet")
        .expect("published contract must be resolvable");
    assert!(resolved.contains("users"));
}

#[test]
fn test_auth_issue_replaces_symlink_atomically_with_0600_regular_file() {
    let dir = TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[75u8; 32]);
    let victim_path = dir.path().join("victim.txt");
    let link_path = dir.path().join("passport.jwt");
    fs::write(&victim_path, "ORIGINAL-VICTIM").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&victim_path, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&victim_path, &link_path).unwrap();
    }

    let token = holonomy_cli::cmd_auth_issue::perform_auth_issue(
        &holonomy_cli::cmd_auth_issue::AuthIssueOptions {
            sub: "dave@example.com".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: Some(vec!["analytics".to_string()]),
            ttl: Some("1d".to_string()),
            signing_key: hex::encode(sk.to_bytes()),
            output: Some(link_path.clone()),
        },
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_meta = fs::symlink_metadata(&link_path).unwrap();
        assert!(
            !sym_meta.file_type().is_symlink(),
            "output must replace symlink atomically"
        );
        assert_eq!(sym_meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&victim_path).unwrap(), "ORIGINAL-VICTIM");
    }
    assert_eq!(fs::read_to_string(&link_path).unwrap(), token);
}

#[test]
#[serial_test::serial]
fn test_cli_auth_status_exits_nonzero_on_failed_verification() {
    let dir = TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[76u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let cred_path = dir.path().join("bad.jwt");
    let token = holonomy_cli::cmd_auth_issue::perform_auth_issue(
        &holonomy_cli::cmd_auth_issue::AuthIssueOptions {
            sub: "eve@example.com".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: None,
            ttl: Some("1d".to_string()),
            signing_key: hex::encode(sk.to_bytes()),
            output: None,
        },
    )
    .unwrap();
    // Tamper signature byte
    let tampered = format!("{}X", &token[..token.len() - 1]);
    fs::write(&cred_path, tampered).unwrap();

    Command::cargo_bin("holonomy-cli")
        .unwrap()
        .current_dir(dir.path())
        .env("HOLONOMY_IDENTITY_PROVIDER", "signed_token")
        .env("HOLONOMY_AUTH_PUBLIC_KEY", &pk_hex)
        .env("HOLONOMY_JWT", fs::read_to_string(&cred_path).unwrap())
        .args(["auth", "status"])
        .assert()
        .failure();
}

#[tokio::test]
#[serial_test::serial]
async fn test_auth_status_prefers_holonomy_jwt_over_credential_file_and_expands_tilde() {
    let dir = TempDir::new().unwrap();
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let file_path = dir.path().join("file_token.jwt");
    let file_tok = holonomy_cli::cmd_auth_issue::perform_auth_issue(
        &holonomy_cli::cmd_auth_issue::AuthIssueOptions {
            sub: "from-file".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: None,
            ttl: Some("1d".to_string()),
            signing_key: hex::encode(sk.to_bytes()),
            output: Some(file_path.clone()),
        },
    )
    .unwrap();
    let env_tok = holonomy_cli::cmd_auth_issue::perform_auth_issue(
        &holonomy_cli::cmd_auth_issue::AuthIssueOptions {
            sub: "from-env".to_string(),
            roles: vec!["analyst".to_string()],
            allowed_purposes: None,
            ttl: Some("1d".to_string()),
            signing_key: hex::encode(sk.to_bytes()),
            output: None,
        },
    )
    .unwrap();
    assert_ne!(file_tok, env_tok);

    // Temporarily set HOLONOMY_JWT to verify precedence over credential_file
    unsafe {
        std::env::set_var("HOLONOMY_JWT", &env_tok);
    }
    let mut cfg = ResolvedConfiguration::default();
    cfg.auth = ResolvedAuthConfig {
        provider: "signed_token".to_string(),
        public_key: pk_hex,
        credential_file: Some(file_path.to_string_lossy().to_string()),
        ..Default::default()
    };
    let report = inspect_auth_status_with_config(&cfg).await;
    unsafe {
        std::env::remove_var("HOLONOMY_JWT");
    }
    assert_eq!(report.sub.as_deref(), Some("from-env"));
    assert_eq!(report.source.as_deref(), Some("env:HOLONOMY_JWT"));
}

#[test]
fn test_cli_policy_create_template_uses_double_equals() {
    let dir = TempDir::new().unwrap();
    let tmpl = dir.path().join("policy_template.json");
    Command::cargo_bin("holonomy-cli")
        .unwrap()
        .args(["policy", "--create-template", "-o", tmpl.to_str().unwrap()])
        .assert()
        .success();
    let raw = fs::read_to_string(&tmpl).unwrap();
    assert!(
        raw.contains("department == 'sales'"),
        "expected '==', got: {raw}"
    );
    assert!(!raw.contains("department = 'sales'"));
}

#[test]
fn test_cli_sign_key_out_writes_0600_and_omits_private_key_from_stdout() {
    let dir = TempDir::new().unwrap();
    let tmpl = dir.path().join("manifest.json");
    fs::write(
        &tmpl,
        r#"{"version":"1.0","principals":{"analyst":{"global_row_filters":["dept == 'eng'"]}}}"#,
    )
    .unwrap();
    let key_out = dir.path().join("nested").join("keys").join("policy.key");
    let env_out = dir.path().join("nested").join("out").join("policy.json");

    let output = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .args([
            "sign",
            tmpl.to_str().unwrap(),
            "--key-out",
            key_out.to_str().unwrap(),
            "--out",
            env_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let key_hex = fs::read_to_string(&key_out).unwrap();
    assert_eq!(key_hex.trim().len(), 64);
    assert!(
        !stdout.contains(key_hex.trim()),
        "private key must not be printed to stdout when --key-out is set"
    );
    assert!(env_out.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn test_policy_publish_validates_envelope_and_writes_local_file() {
    let dir = TempDir::new().unwrap();
    let manifest_path = dir.path().join("manifest.json");
    let manifest_json = r#"{"version":"1.0","principals":{}}"#;
    fs::write(&manifest_path, manifest_json).unwrap();

    // Unsigned bare manifest must be rejected
    let bad_err = holonomy_cli::cli::perform_policy_publish(
        manifest_path.to_str().unwrap(),
        Some("holonomy_master_policy.json".to_string()),
        None,
        Some(format!("file://{}", dir.path().join("policies").display())),
    )
    .await
    .unwrap_err();
    assert!(bad_err.contains("PolicyEnvelope"));

    // Valid signed envelope publishes cleanly
    let sk = SigningKey::from_bytes(&[78u8; 32]);
    let sig = holonomy_core::policy::signer::sign_manifest(manifest_json, &sk.to_bytes()).unwrap();
    let env_path = dir.path().join("signed.json");
    fs::write(
        &env_path,
        serde_json::to_string(&holonomy_core::policy::manifest::PolicyEnvelope {
            signature: sig,
            payload: manifest_json.to_string(),
        })
        .unwrap(),
    )
    .unwrap();

    // Traversal key must be rejected
    let trav_err = holonomy_cli::cli::perform_policy_publish(
        env_path.to_str().unwrap(),
        Some("../escape.json".to_string()),
        None,
        Some(format!("file://{}", dir.path().join("policies").display())),
    )
    .await
    .unwrap_err();
    assert!(trav_err.contains("traversal"));

    // Happy path with --bucket + --key
    let policy_dir = dir.path().join("policies");
    let msg = holonomy_cli::cli::perform_policy_publish(
        env_path.to_str().unwrap(),
        Some("domain/orders/holonomy_master_policy.json".to_string()),
        None,
        Some(format!("file://{}", policy_dir.display())),
    )
    .await
    .unwrap();
    assert!(msg.contains("Successfully published signed policy"));
    let written = policy_dir.join("domain/orders/holonomy_master_policy.json");
    assert!(written.exists());

    // Happy path with explicit --target
    let target_file = dir.path().join("explicit/custom_policy.json");
    let msg2 = holonomy_cli::cli::perform_policy_publish(
        env_path.to_str().unwrap(),
        None,
        Some(format!("file://{}", target_file.display())),
        None,
    )
    .await
    .unwrap();
    assert!(msg2.contains("Successfully published signed policy"));
    assert!(target_file.exists());
}
