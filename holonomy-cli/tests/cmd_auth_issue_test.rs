use ed25519_dalek::SigningKey;
use holonomy_cli::cmd_auth_issue::{AuthIssueOptions, parse_ttl_duration, perform_auth_issue};
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::auth::offline_token::verify_offline_token;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_auth_issue_hex_key_and_roundtrip() {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let sk_hex = hex::encode(sk.to_bytes());

    let dir = TempDir::new().unwrap();
    let out_path = dir.path().join("creds").join("passport.jwt");

    let token = perform_auth_issue(&AuthIssueOptions {
        sub: "dev@example.com".to_string(),
        roles: vec!["data-scientist".to_string()],
        allowed_purposes: Some(vec!["analytics".to_string()]),
        ttl: Some("30d".to_string()),
        signing_key: sk_hex,
        output: Some(out_path.clone()),
    })
    .expect("should issue passport token");

    let saved = fs::read_to_string(&out_path).unwrap();
    assert_eq!(saved, token);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let ctx = verify_offline_token(&token, &pk_hex).expect("token should verify");
    assert_eq!(ctx.trust_level, IdentityTrustLevel::OfflineSigned);
    assert_eq!(ctx.sub.as_deref(), Some("dev@example.com"));
    assert!(ctx.principals.contains(&"data-scientist".to_string()));
}

#[test]
fn test_auth_issue_keyfile_permissions_and_ttl_limits() {
    let sk = SigningKey::from_bytes(&[99u8; 32]);
    let sk_hex = hex::encode(sk.to_bytes());
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("auth_ed25519.key");
    fs::write(&key_path, &sk_hex).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = perform_auth_issue(&AuthIssueOptions {
            sub: "dev".to_string(),
            roles: vec![],
            allowed_purposes: None,
            ttl: None,
            signing_key: key_path.to_string_lossy().to_string(),
            output: None,
        })
        .unwrap_err();
        assert!(err.contains("disallowed mode"), "unexpected error: {}", err);

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let token = perform_auth_issue(&AuthIssueOptions {
        sub: "dev".to_string(),
        roles: vec!["reader".to_string()],
        allowed_purposes: None,
        ttl: None,
        signing_key: key_path.to_string_lossy().to_string(),
        output: None,
    })
    .expect("0600 keyfile should succeed");
    assert_eq!(token.split('.').count(), 3);

    assert!(parse_ttl_duration("90d").is_ok());
    assert!(parse_ttl_duration("91d").is_err());
    assert!(parse_ttl_duration("0s").is_err());
    assert!(parse_ttl_duration("-5d").is_err());
    assert_eq!(parse_ttl_duration("1d").unwrap(), 86_400);
    assert_eq!(parse_ttl_duration("24h").unwrap(), 86_400);
    assert_eq!(parse_ttl_duration("60m").unwrap(), 3_600);
    assert_eq!(parse_ttl_duration("30s").unwrap(), 30);

    // Raw 32-byte keyfile with 0400 permissions + empty allowed_purposes
    let raw_key_path = dir.path().join("raw.key");
    fs::write(&raw_key_path, sk.to_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&raw_key_path, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let raw_token = perform_auth_issue(&AuthIssueOptions {
        sub: "raw-user".to_string(),
        roles: vec!["reader".to_string()],
        allowed_purposes: Some(vec![]),
        ttl: Some("1h".to_string()),
        signing_key: raw_key_path.to_string_lossy().to_string(),
        output: None,
    })
    .expect("0400 raw 32-byte keyfile should succeed");
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let ctx = verify_offline_token(&raw_token, &pk_hex).unwrap();
    assert_eq!(ctx.allowed_purposes, Some(vec![]));
}
