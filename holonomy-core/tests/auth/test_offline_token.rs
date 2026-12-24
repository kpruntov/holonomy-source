use ed25519_dalek::SigningKey;
use holonomy_core::auth::declared::{parse_git_config_email, resolve_declared_identity};
use holonomy_core::auth::jwt_validator::IdentityTrustLevel;
use holonomy_core::auth::offline_token::{
    DEFAULT_OFFLINE_TOKEN_TTL_SECS, MAX_OFFLINE_TOKEN_TTL_SECS, OfflineTokenClaims,
    check_purpose_allowed, issue_offline_token, verify_offline_token, verify_offline_token_at,
};

fn test_keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes();
    (sk.to_bytes(), pk)
}

#[test]
fn test_issue_and_verify_offline_passport() {
    let (sk, pk) = test_keypair(7);
    let now = chrono::Utc::now().timestamp();
    let claims = OfflineTokenClaims {
        sub: "alice@example.com".to_string(),
        roles: vec!["data-scientist".to_string(), "analyst".to_string()],
        allowed_purposes: Some(vec!["analytics".to_string()]),
        iat: now - 10,
        exp: now + DEFAULT_OFFLINE_TOKEN_TTL_SECS,
    };

    let token = issue_offline_token(&claims, &sk).expect("should issue token");
    let pk_hex = hex::encode(pk);
    let ctx = verify_offline_token(&token, &pk_hex).expect("should verify token");

    assert_eq!(ctx.sub.as_deref(), Some("alice@example.com"));
    assert_eq!(ctx.trust_level, IdentityTrustLevel::OfflineSigned);
    assert_eq!(
        ctx.token_lifetime_secs,
        Some(DEFAULT_OFFLINE_TOKEN_TTL_SECS + 10)
    );
    assert!(ctx.principals.contains(&"alice@example.com".to_string()));
    assert!(ctx.principals.contains(&"data-scientist".to_string()));
    assert!(ctx.principals.contains(&"analyst".to_string()));
    assert_eq!(ctx.allowed_purposes, Some(vec!["analytics".to_string()]));

    // Case-insensitive exact purpose match
    assert!(check_purpose_allowed(&ctx, Some("ANALYTICS")).is_ok());
    assert!(check_purpose_allowed(&ctx, Some("billing")).is_err());
    assert!(check_purpose_allowed(&ctx, None).is_err());
}

#[test]
fn test_offline_token_rejections() {
    let (sk, pk) = test_keypair(11);
    let (_, other_pk) = test_keypair(22);
    let now = 1_750_000_000_i64;

    let valid_claims = OfflineTokenClaims {
        sub: "bob".to_string(),
        roles: vec!["reader".to_string()],
        allowed_purposes: None,
        iat: now,
        exp: now + 3600,
    };
    let token = issue_offline_token(&valid_claims, &sk).unwrap();

    // Wrong public key
    assert!(verify_offline_token_at(&token, &other_pk, now + 10).is_err());

    // Tampered signature
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[2].push('A');
    assert!(verify_offline_token_at(&parts.join("."), &pk, now + 10).is_err());

    // Expired token
    assert!(verify_offline_token_at(&token, &pk, now + 3600).is_err());

    // Future iat beyond 60s leeway
    assert!(verify_offline_token_at(&token, &pk, now - 61).is_err());

    // TTL > 90 days rejected at issuance
    let over_ttl = OfflineTokenClaims {
        iat: now,
        exp: now + MAX_OFFLINE_TOKEN_TTL_SECS + 1,
        ..valid_claims.clone()
    };
    assert!(issue_offline_token(&over_ttl, &sk).is_err());

    // Wildcard '*' in allowed_purposes rejected
    let wildcard_claims = OfflineTokenClaims {
        allowed_purposes: Some(vec!["*".to_string()]),
        ..valid_claims.clone()
    };
    assert!(issue_offline_token(&wildcard_claims, &sk).is_err());

    // Wrong header alg/typ rejected
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::Signer;
    let bad_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap());
    let input = format!("{}.{}", bad_header, payload_b64);
    let sig = SigningKey::from_bytes(&sk).sign(input.as_bytes());
    let bad_typ_token = format!("{}.{}", input, URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    assert!(verify_offline_token_at(&bad_typ_token, &pk, now + 1).is_err());

    // Missing iat / exp rejected
    let good_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"holonomy-passport+jwt"}"#);
    let no_exp_payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"bob","iat":1750000000}"#);
    let input2 = format!("{}.{}", good_header, no_exp_payload);
    let sig2 = SigningKey::from_bytes(&sk).sign(input2.as_bytes());
    let no_exp_token = format!("{}.{}", input2, URL_SAFE_NO_PAD.encode(sig2.to_bytes()));
    assert!(verify_offline_token_at(&no_exp_token, &pk, now + 1).is_err());
}

#[test]
fn test_check_purpose_allowed_empty_and_none() {
    let mut ctx = resolve_declared_identity(Some("analyst"));
    ctx.allowed_purposes = None;
    assert!(check_purpose_allowed(&ctx, Some("anything")).is_ok());
    assert!(check_purpose_allowed(&ctx, None).is_ok());

    ctx.allowed_purposes = Some(vec![]);
    assert!(check_purpose_allowed(&ctx, Some("analytics")).is_err());
    assert!(check_purpose_allowed(&ctx, None).is_err());
}

#[test]
fn test_parse_git_config_email_and_declared_identity() {
    let sample = r#"
[core]
    repositoryformatversion = 0
[user]
    name = Alice Example
    email = "alice@company.example" # work email
[remote "origin"]
    url = https://example.com/repo.git
"#;
    assert_eq!(
        parse_git_config_email(sample).as_deref(),
        Some("alice@company.example")
    );
    assert_eq!(parse_git_config_email("[core]\nemail = nope@x\n"), None);

    let ctx = resolve_declared_identity(Some("data-scientist, analyst"));
    assert_eq!(ctx.trust_level, IdentityTrustLevel::Declared);
    assert_eq!(
        ctx.principals,
        vec!["analyst".to_string(), "data-scientist".to_string()],
        "explicit declared roles must not inject ambient $USER into principals"
    );

    // Git config precedence: last [user] email wins
    let multi = "[user]\nemail = first@example.com\n[user]\nemail = second@example.com\n";
    assert_eq!(
        parse_git_config_email(multi).as_deref(),
        Some("second@example.com")
    );
}

#[test]
fn test_independent_ed25519_oracle_bitflip_and_verifier_bounds() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::Signer;
    use holonomy_core::auth::jwt_validator::UserContext;

    let (sk, pk) = test_keypair(55);
    let now = 1_750_000_000_i64;
    let signing_key = SigningKey::from_bytes(&sk);

    let sign_raw = |header_json: &str, payload_json: &str| -> String {
        let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let input = format!("{}.{}", h, p);
        let sig = signing_key.sign(input.as_bytes());
        format!("{}.{}", input, URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    };

    // Independent oracle token constructed without `issue_offline_token`
    let good_hdr = r#"{"alg":"EdDSA","typ":"holonomy-passport+jwt"}"#;
    let good_payload = format!(
        r#"{{"sub":"oracle","roles":["r1"],"allowed_purposes":["analytics"],"iat":{},"exp":{}}}"#,
        now,
        now + 3600
    );
    let token = sign_raw(good_hdr, &good_payload);
    let ctx = verify_offline_token_at(&token, &pk, now).expect("oracle token must verify");
    assert_eq!(ctx.trust_level, IdentityTrustLevel::OfflineSigned);
    assert_eq!(ctx.token_lifetime_secs, Some(3600));

    // UserContext JSON roundtrip preserves trust_level and restrictions (no escalation!)
    let roundtrip: UserContext =
        serde_json::from_str(&serde_json::to_string(&ctx).unwrap()).unwrap();
    assert_eq!(roundtrip.trust_level, IdentityTrustLevel::OfflineSigned);
    assert_eq!(
        roundtrip.allowed_purposes,
        Some(vec!["analytics".to_string()])
    );
    assert_eq!(roundtrip.token_lifetime_secs, Some(3600));

    // Single bit flip inside a valid 64-byte signature MUST fail verification
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
    sig_bytes[10] ^= 0x01;
    parts[2] = URL_SAFE_NO_PAD.encode(&sig_bytes);
    assert!(verify_offline_token_at(&parts.join("."), &pk, now).is_err());

    // Boundary checks: iat == now + 60 allowed, iat == now + 61 rejected, exp == now rejected
    assert!(verify_offline_token_at(&token, &pk, now - 60).is_ok());
    assert!(verify_offline_token_at(&token, &pk, now - 61).is_err());
    assert!(verify_offline_token_at(&token, &pk, now + 3600).is_err());

    // Verifier-side rejections on signed malformed tokens
    let wrong_alg = sign_raw(
        r#"{"alg":"RS256","typ":"holonomy-passport+jwt"}"#,
        &good_payload,
    );
    assert!(verify_offline_token_at(&wrong_alg, &pk, now).is_err());

    let with_crit = sign_raw(
        r#"{"alg":"EdDSA","typ":"holonomy-passport+jwt","crit":["exp"]}"#,
        &good_payload,
    );
    assert!(verify_offline_token_at(&with_crit, &pk, now).is_err());

    let neg_iat_overflow = sign_raw(
        good_hdr,
        &format!(r#"{{"sub":"x","iat":-100,"exp":{}}}"#, i64::MAX),
    );
    assert!(verify_offline_token_at(&neg_iat_overflow, &pk, now).is_err());

    let over_90d = sign_raw(
        good_hdr,
        &format!(
            r#"{{"sub":"x","iat":{},"exp":{}}}"#,
            now,
            now + MAX_OFFLINE_TOKEN_TTL_SECS + 1
        ),
    );
    assert!(verify_offline_token_at(&over_90d, &pk, now).is_err());

    let wildcard = sign_raw(
        good_hdr,
        &format!(
            r#"{{"sub":"x","allowed_purposes":["*"],"iat":{},"exp":{}}}"#,
            now,
            now + 60
        ),
    );
    assert!(verify_offline_token_at(&wildcard, &pk, now).is_err());
}
