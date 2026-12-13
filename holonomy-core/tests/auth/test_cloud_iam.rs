use aws_credential_types::Credentials;
use holonomy_core::auth::cloud_iam::{
    normalize_identity_provider, parse_aws_arn_principals, parse_gcp_tokeninfo_principals,
    resolve_aws_iam_identity_with_client, resolve_gcp_iam_identity,
};

#[test]
fn test_parse_aws_arn_principals_assumed_role_user_and_invalid() {
    let assumed = parse_aws_arn_principals(
        "arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com",
    )
    .expect("assumed-role ARN should parse");

    assert_eq!(
        assumed.sub.as_deref(),
        Some("arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com")
    );
    assert_eq!(assumed.email.as_deref(), Some("alice@company.com"));
    assert_eq!(
        assumed.principals,
        vec![
            "DataScientistRole",
            "alice@company.com",
            "arn:aws:iam::123456789012:role/DataScientistRole",
            "arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com",
        ]
    );

    let iam_user =
        parse_aws_arn_principals("arn:aws-us-gov:iam::999999999999:user/data-team/etl-bot")
            .expect("IAM user ARN should parse");
    assert_eq!(iam_user.email, None);
    assert_eq!(
        iam_user.principals,
        vec![
            "arn:aws-us-gov:iam::999999999999:user/data-team/etl-bot",
            "etl-bot",
        ]
    );

    assert!(parse_aws_arn_principals("not-an-arn").is_err());
    assert!(parse_aws_arn_principals("").is_err());
}

#[tokio::test]
async fn test_resolve_aws_iam_identity_against_mock_sts_and_fail_closed() {
    let mut server = mockito::Server::new_async().await;
    let sts_xml = r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com</Arn>
    <UserId>AROAIOSFODNN7EXAMPLE:alice@company.com</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata>
    <RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId>
  </ResponseMetadata>
</GetCallerIdentityResponse>"#;

    let ok_mock = server
        .mock("POST", "/")
        .with_status(200)
        .with_header("content-type", "text/xml")
        .with_body(sts_xml)
        .expect(1)
        .create_async()
        .await;

    let creds = Credentials::new("AKIAEXAMPLE", "secret-example", None, None, "test");
    let sts_cfg = aws_sdk_sts::config::Builder::new()
        .behavior_version(aws_sdk_sts::config::BehaviorVersion::latest())
        .credentials_provider(creds)
        .region(aws_sdk_sts::config::Region::new("us-east-1"))
        .endpoint_url(server.url())
        .build();
    let client = aws_sdk_sts::Client::from_conf(sts_cfg);

    let cache_key = format!("test-sts-cache-{}", server.url());
    let first = resolve_aws_iam_identity_with_client(&client, Some(&cache_key))
        .await
        .expect("STS mock call should succeed");
    let second = resolve_aws_iam_identity_with_client(&client, Some(&cache_key))
        .await
        .expect("Cached STS call should succeed");

    assert_eq!(first, second);
    assert_eq!(first.email.as_deref(), Some("alice@company.com"));
    assert!(first.principals.contains(&"DataScientistRole".to_string()));
    assert!(
        first
            .principals
            .contains(&"arn:aws:iam::123456789012:role/DataScientistRole".to_string())
    );
    assert_eq!(
        first.extra.get("aws_account").and_then(|v| v.as_str()),
        Some("123456789012")
    );
    ok_mock.assert_async().await;

    // Fail-closed on expired/invalid STS credentials (without cache).
    let mut err_server = mockito::Server::new_async().await;
    let err_xml = r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>ExpiredToken</Code>
    <Message>The security token included in the request is expired</Message>
  </Error>
</ErrorResponse>"#;
    let _err_mock = err_server
        .mock("POST", "/")
        .with_status(403)
        .with_header("content-type", "text/xml")
        .with_body(err_xml)
        .create_async()
        .await;

    let err_cfg = aws_sdk_sts::config::Builder::new()
        .behavior_version(aws_sdk_sts::config::BehaviorVersion::latest())
        .credentials_provider(Credentials::new(
            "AKIAEXPIRED",
            "secret",
            None,
            None,
            "test",
        ))
        .region(aws_sdk_sts::config::Region::new("us-east-1"))
        .endpoint_url(err_server.url())
        .build();
    let err_client = aws_sdk_sts::Client::from_conf(err_cfg);

    let err = resolve_aws_iam_identity_with_client(&err_client, None)
        .await
        .unwrap_err();
    assert!(
        err.contains("AWS IAM identity resolution failed"),
        "{}",
        err
    );
}

#[tokio::test]
async fn test_resolve_gcp_iam_identity_against_mock_tokeninfo_and_fail_closed() {
    let mut server = mockito::Server::new_async().await;
    let endpoint = format!("{}/tokeninfo", server.url());

    let ok_mock = server
        .mock("POST", "/tokeninfo")
        .match_body("access_token=test-gcp-token")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            serde_json::json!({
                "email": "etl@my-proj.iam.gserviceaccount.com",
                "email_verified": "true",
                "expires_in": "3599",
                "sub": "10987654321"
            })
            .to_string(),
        )
        .expect(1)
        .create_async()
        .await;

    let ctx = resolve_gcp_iam_identity(Some("test-gcp-token"), None, Some(&endpoint))
        .await
        .expect("GCP tokeninfo mock should succeed");
    assert_eq!(
        ctx.email.as_deref(),
        Some("etl@my-proj.iam.gserviceaccount.com")
    );
    assert_eq!(ctx.sub.as_deref(), Some("10987654321"));
    assert_eq!(
        ctx.principals,
        vec!["10987654321", "etl@my-proj.iam.gserviceaccount.com",]
    );
    ok_mock.assert_async().await;

    // Unverified email (both false and missing email_verified) must fail closed.
    let unverified_err = parse_gcp_tokeninfo_principals(&serde_json::json!({
        "email": "unverified@example.com",
        "email_verified": false
    }))
    .unwrap_err();
    assert!(unverified_err.contains("unverified"), "{}", unverified_err);

    let missing_flag_err = parse_gcp_tokeninfo_principals(&serde_json::json!({
        "email": "noflag@example.com"
    }))
    .unwrap_err();
    assert!(
        missing_flag_err.contains("unverified"),
        "{}",
        missing_flag_err
    );

    // 401 token rejection must fail closed.
    let mut err_server = mockito::Server::new_async().await;
    let err_endpoint = format!("{}/tokeninfo", err_server.url());
    let _err_mock = err_server
        .mock("POST", "/tokeninfo")
        .with_status(401)
        .with_body("invalid_token")
        .create_async()
        .await;

    let err = resolve_gcp_iam_identity(Some("bad-token"), None, Some(&err_endpoint))
        .await
        .unwrap_err();
    assert!(
        err.contains("GCP IAM tokeninfo rejected credentials"),
        "{}",
        err
    );
}

#[test]
fn test_normalize_identity_provider_rejects_typos() {
    assert_eq!(normalize_identity_provider("").unwrap(), "oidc");
    assert_eq!(normalize_identity_provider(" OIDC ").unwrap(), "oidc");
    assert_eq!(normalize_identity_provider("AWS_IAM").unwrap(), "aws_iam");
    assert_eq!(normalize_identity_provider("gcp_iam").unwrap(), "gcp_iam");
    assert_eq!(normalize_identity_provider("mock").unwrap(), "mock");

    for bad in ["aws", "aws-iam", "gcp", "keycloak"] {
        let err = normalize_identity_provider(bad).unwrap_err();
        assert!(
            err.contains("Unsupported identity_provider"),
            "Unexpected error for '{}': {}",
            bad,
            err
        );
    }
}
