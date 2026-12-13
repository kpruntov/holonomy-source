// @trace TASK-085
// @trace TASK-134
use crate::cli::Cli;
use clap::Parser;
use serial_test::serial;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::NamedTempFile;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
#[serial]
async fn test_auth_login_args() {
    let args = vec!["holonomy", "auth", "login"];
    let result = Cli::try_parse_from(args);
    assert!(
        result.is_ok(),
        "Failed to parse auth login subcommand: {:?}",
        result.err()
    );
}

#[tokio::test]
#[serial]
async fn test_fallback_token_file() {
    let temp_file = NamedTempFile::new().unwrap();
    fs::write(temp_file.path(), "test-token").unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(temp_file.path().to_str().unwrap().to_string());

    let result = crate::cmd_auth::perform_login_with_config(&config).await;
    assert!(result.is_ok());
}

#[tokio::test]
#[serial]
async fn test_oidc_device_flow() {
    let mock_server = MockServer::start().await;

    let device_auth_resp = serde_json::json!({
        "device_code": "dc123",
        "user_code": "uc123",
        "verification_uri_complete": format!("{}/verify", mock_server.uri()),
        "interval": 1
    });

    Mock::given(method("POST"))
        .and(path("/protocol/openid-connect/auth/device"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&device_auth_resp))
        .mount(&mock_server)
        .await;

    let poll_count = Arc::new(AtomicUsize::new(0));
    let poll_count_clone = poll_count.clone();

    // Wiremock custom responder to simulate authorization_pending then success
    let token_mock = Mock::given(method("POST"))
        .and(path("/protocol/openid-connect/token"))
        .respond_with(move |_: &wiremock::Request| {
            let count = poll_count_clone.fetch_add(1, Ordering::SeqCst);
            if count < 1 {
                ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": "authorization_pending"
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "mocked-access-token",
                    "id_token": "mocked-id-token"
                }))
            }
        });

    mock_server.register(token_mock).await;

    let temp_home = tempfile::tempdir().unwrap();
    let creds_path = temp_home.path().join("credentials");

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.issuer = mock_server.uri();
    config.auth.client_id = "test-client".to_string();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let result = crate::cmd_auth::perform_login_with_config(&config).await;
    assert!(result.is_ok());

    assert!(creds_path.exists());
    let loaded = holonomy_core::auth::oidc::read_credentials_file(&creds_path).unwrap();
    assert_eq!(loaded.access_token, "mocked-access-token");
    assert_eq!(
        loaded.token_endpoint.as_deref(),
        Some(format!("{}/protocol/openid-connect/token", mock_server.uri()).as_str())
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
#[serial]
async fn test_auth_logout_success() {
    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    fs::write(&creds_path, "test-token").unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    assert!(creds_path.exists());
    let result = crate::cmd_auth::perform_logout_with_config(&config).await;
    assert!(result.is_ok());
    assert!(!creds_path.exists());
}

#[tokio::test]
#[serial]
async fn test_auth_logout_no_file() {
    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    assert!(!creds_path.exists());
    let result = crate::cmd_auth::perform_logout_with_config(&config).await;
    // Should succeed gracefully if file doesn't exist
    assert!(result.is_ok());
}

#[tokio::test]
#[serial]
async fn test_auth_logout_revokes_token_via_rfc7009() {
    use wiremock::matchers::body_string_contains;

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": mock_server.uri(),
            "revocation_endpoint": format!("{}/oauth2/revoke", mock_server.uri())
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth2/revoke"))
        .and(body_string_contains("token=secret-access-token"))
        .and(body_string_contains("client_id=test-client"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    fs::write(&creds_path, "secret-access-token").unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.issuer = mock_server.uri();
    config.auth.client_id = "test-client".to_string();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let result = crate::cmd_auth::perform_logout_with_config(&config).await;
    assert!(result.is_ok());
    assert!(!creds_path.exists());
    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_auth_logout_clears_local_credentials_when_idp_unreachable() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/protocol/openid-connect/revoke"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    fs::write(&creds_path, "secret-access-token").unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.issuer = mock_server.uri();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let result = crate::cmd_auth::perform_logout_with_config(&config).await;
    assert!(result.is_ok());
    assert!(!creds_path.exists());
    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_oidc_discovery_non_keycloak_device_flow_and_refresh_token_saved() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": mock_server.uri(),
            "device_authorization_endpoint": format!("{}/oauth2/v1/device/authorize", mock_server.uri()),
            "token_endpoint": format!("{}/oauth2/v1/token", mock_server.uri()),
            "jwks_uri": format!("{}/oauth2/v1/keys", mock_server.uri()),
            "scopes_supported": ["openid", "profile", "offline_access"]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth2/v1/device/authorize"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dc-okta",
            "user_code": "UC-OKTA",
            "verification_uri_complete": format!("{}/activate", mock_server.uri()),
            "interval": 1
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth2/v1/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "okta-access-token",
            "refresh_token": "okta-refresh-token",
            "expires_in": 900
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    let config_path = temp_dir.path().join("config.toml");

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let options = crate::cmd_auth::LoginOptions {
        issuer: Some(mock_server.uri()),
        client_id: Some("org-holonomy-cli".to_string()),
        flow: crate::cmd_auth::AuthFlow::Device,
        no_browser: true,
        save_config: true,
        config_path: Some(config_path.clone()),
        ..Default::default()
    };

    crate::cmd_auth::perform_login_with_config_and_notifier(&config, options, None)
        .await
        .unwrap();

    let saved = holonomy_core::auth::oidc::read_credentials_file(&creds_path).unwrap();
    assert_eq!(saved.access_token, "okta-access-token");
    assert_eq!(saved.refresh_token.as_deref(), Some("okta-refresh-token"));
    assert!(saved.expires_at.is_some());
    assert_eq!(
        saved.token_endpoint.as_deref(),
        Some(format!("{}/oauth2/v1/token", mock_server.uri()).as_str())
    );

    let cfg_toml = fs::read_to_string(&config_path).unwrap();
    let parsed_cfg = holonomy_core::config::Configuration::from_toml(&cfg_toml).unwrap();
    let auth_cfg = parsed_cfg.auth.unwrap();
    assert_eq!(auth_cfg.issuer.as_deref(), Some(mock_server.uri().as_str()));
    assert_eq!(auth_cfg.client_id.as_deref(), Some("org-holonomy-cli"));
    assert_eq!(
        auth_cfg.jwks_url.as_deref(),
        Some(format!("{}/oauth2/v1/keys", mock_server.uri()).as_str())
    );

    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_oidc_browser_pkce_loopback_flow_success_and_state_mismatch() {
    use wiremock::matchers::body_string_contains;

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": mock_server.uri(),
            "authorization_endpoint": format!("{}/authorize", mock_server.uri()),
            "token_endpoint": format!("{}/token", mock_server.uri()),
            "scopes_supported": ["openid", "profile", "offline_access"]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=auth-code-999"))
        .and(body_string_contains("code_verifier="))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "browser-access-token",
            "refresh_token": "browser-refresh-token",
            "expires_in": 1800
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let options = crate::cmd_auth::LoginOptions {
        issuer: Some(mock_server.uri()),
        client_id: Some("holonomy-cli".to_string()),
        flow: crate::cmd_auth::AuthFlow::Browser,
        no_browser: true,
        save_config: false,
        ..Default::default()
    };

    let callback_driver = tokio::spawn(async move {
        let auth_url = rx.await.unwrap();
        let parsed = reqwest::Url::parse(&auth_url).unwrap();
        let mut redirect_uri = None;
        let mut state = None;
        for (k, v) in parsed.query_pairs() {
            if k == "redirect_uri" {
                redirect_uri = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }
        let redirect_uri = redirect_uri.unwrap();
        let state = state.unwrap();

        let client = reqwest::Client::new();
        // Browser often requests /favicon.ico first; verify server ignores it.
        let base_redirect = redirect_uri.trim_end_matches("/callback");
        let _ = client
            .get(format!("{}/favicon.ico", base_redirect))
            .send()
            .await
            .unwrap();

        let resp = client
            .get(format!(
                "{}?code=auth-code-999&state={}",
                redirect_uri, state
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    });

    crate::cmd_auth::perform_login_with_config_and_notifier(&config, options, Some(tx))
        .await
        .unwrap();
    callback_driver.await.unwrap();

    let saved = holonomy_core::auth::oidc::read_credentials_file(&creds_path).unwrap();
    assert_eq!(saved.access_token, "browser-access-token");
    assert_eq!(
        saved.refresh_token.as_deref(),
        Some("browser-refresh-token")
    );
    mock_server.verify().await;

    // Now verify state mismatch is rejected.
    let (tx2, rx2) = tokio::sync::oneshot::channel::<String>();
    let bad_options = crate::cmd_auth::LoginOptions {
        issuer: Some(mock_server.uri()),
        client_id: Some("holonomy-cli".to_string()),
        flow: crate::cmd_auth::AuthFlow::Browser,
        no_browser: true,
        save_config: false,
        ..Default::default()
    };

    let bad_driver = tokio::spawn(async move {
        let auth_url = rx2.await.unwrap();
        let parsed = reqwest::Url::parse(&auth_url).unwrap();
        let redirect_uri = parsed
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let resp = reqwest::Client::new()
            .get(format!(
                "{}?code=auth-code-999&state=evil-state",
                redirect_uri
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    });

    let err =
        crate::cmd_auth::perform_login_with_config_and_notifier(&config, bad_options, Some(tx2))
            .await
            .unwrap_err();
    bad_driver.await.unwrap();
    assert!(err.to_string().contains("state mismatch"));
}

#[tokio::test]
#[serial]
async fn test_auth_token_client_credentials_and_refresh() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": mock_server.uri(),
            "token_endpoint": format!("{}/oauth/token", mock_server.uri())
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "m2m-token-1",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let token = crate::cmd_auth::perform_token_with_config(
        &config,
        crate::cmd_auth::TokenOptions {
            issuer: Some(mock_server.uri()),
            client_id: Some("svc-pipeline".to_string()),
            client_secret: Some("svc-secret".to_string()),
            scope: Some("data:read".to_string()),
            save: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(token, "m2m-token-1");
    assert_eq!(
        holonomy_core::auth::oidc::read_credentials_file(&creds_path)
            .unwrap()
            .access_token,
        "m2m-token-1"
    );
    mock_server.verify().await;

    // Also verify refreshing an expired stored credential file via `auth token`.
    let refresh_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "refreshed-cli-token",
            "refresh_token": "rt-2",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&refresh_server)
        .await;

    let expired_creds = holonomy_core::auth::oidc::StoredCredentials {
        access_token: "old-expired-token".to_string(),
        refresh_token: Some("rt-1".to_string()),
        expires_at: Some(100),
        token_endpoint: Some(format!("{}/token", refresh_server.uri())),
        client_id: Some("holonomy-cli".to_string()),
        issuer: Some(refresh_server.uri()),
    };
    holonomy_core::auth::oidc::write_credentials_file(&creds_path, &expired_creds).unwrap();

    let refreshed = crate::cmd_auth::perform_token_with_config(
        &config,
        crate::cmd_auth::TokenOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(refreshed, "refreshed-cli-token");
    refresh_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_auth_logout_revokes_both_refresh_and_access_tokens_from_json() {
    use wiremock::matchers::body_string_contains;

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": mock_server.uri(),
            "revocation_endpoint": format!("{}/revoke", mock_server.uri())
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/revoke"))
        .and(body_string_contains("token=rt-secret"))
        .and(body_string_contains("token_type_hint=refresh_token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/revoke"))
        .and(body_string_contains("token=at-secret"))
        .and(body_string_contains("token_type_hint=access_token"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    let creds = holonomy_core::auth::oidc::StoredCredentials {
        access_token: "at-secret".to_string(),
        refresh_token: Some("rt-secret".to_string()),
        expires_at: Some(9999999999),
        token_endpoint: Some(format!("{}/token", mock_server.uri())),
        client_id: Some("test-client".to_string()),
        issuer: Some(mock_server.uri()),
    };
    holonomy_core::auth::oidc::write_credentials_file(&creds_path, &creds).unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    crate::cmd_auth::perform_logout_with_config(&config)
        .await
        .unwrap();
    assert!(!creds_path.exists());
    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_auth_status_cli_and_report() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let parsed = Cli::try_parse_from(["holonomy", "auth", "status"]);
    assert!(parsed.is_ok(), "Failed to parse `holonomy auth status`");

    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "sub": "user-uuid-1",
            "email": "analyst@example.com",
            "iss": "https://sso.example.com/realms/data",
            "aud": "holonomy",
            "exp": 253402300799_i64,
            "realm_access": { "roles": ["data-sci-role"] }
        })
        .to_string(),
    );
    let jwt_str = format!("{}.{}.sig", header, payload);

    let temp_dir = tempfile::tempdir().unwrap();
    let creds_path = temp_dir.path().join("credentials");
    let creds = holonomy_core::auth::oidc::StoredCredentials {
        access_token: jwt_str,
        refresh_token: Some("rt-present".to_string()),
        expires_at: Some(253402300799),
        token_endpoint: Some("https://sso.example.com/token".to_string()),
        client_id: Some("holonomy-cli".to_string()),
        issuer: None,
    };
    holonomy_core::auth::oidc::write_credentials_file(&creds_path, &creds).unwrap();

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.credential_file = Some(creds_path.to_str().unwrap().to_string());

    let report = crate::cmd_auth::inspect_auth_status_with_config(&config).await;
    assert!(report.has_refresh_token);
    assert_eq!(report.sub.as_deref(), Some("user-uuid-1"));
    assert_eq!(report.email.as_deref(), Some("analyst@example.com"));
    assert!(report.principals.contains(&"data-sci-role".to_string()));
    assert!(report.principals.contains(&"user-uuid-1".to_string()));
    assert!(report.validation_status.contains("SKIPPED"));

    let rendered = crate::cmd_auth::format_auth_status(&report);
    assert!(rendered.contains("data-sci-role"));
    assert!(rendered.contains("silent renewal enabled"));
}

struct EnvVarGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvVarGuard {
    fn set(pairs: &[(&str, &str)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k.to_string(), std::env::var(k).ok()));
            unsafe {
                std::env::set_var(k, v);
            }
        }
        Self { saved }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => unsafe {
                    std::env::set_var(&k, v);
                },
                None => unsafe {
                    std::env::remove_var(&k);
                },
            }
        }
    }
}

#[tokio::test]
#[serial]
async fn test_auth_status_aws_iam_live_sts() {
    let mock_server = MockServer::start().await;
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

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(sts_xml),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let _guard = EnvVarGuard::set(&[
        ("HOLONOMY_STS_ENDPOINT", &mock_server.uri()),
        ("AWS_ACCESS_KEY_ID", "AKIATESTSTATUS"),
        ("AWS_SECRET_ACCESS_KEY", "secret-status-test"),
        ("AWS_REGION", "us-east-1"),
    ]);

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.provider = "aws_iam".to_string();

    let report = crate::cmd_auth::inspect_auth_status_with_config(&config).await;
    assert_eq!(report.provider, "aws_iam");
    assert_eq!(report.source.as_deref(), Some("cloud_iam (aws_iam)"));
    assert_eq!(report.email.as_deref(), Some("alice@company.com"));
    assert!(report.principals.contains(&"DataScientistRole".to_string()));
    assert!(
        report
            .principals
            .contains(&"arn:aws:iam::123456789012:role/DataScientistRole".to_string())
    );
    assert!(report.validation_status.contains("OK"));

    let rendered = crate::cmd_auth::format_auth_status(&report);
    assert!(rendered.contains("aws_iam"));
    assert!(rendered.contains("DataScientistRole"));
    assert!(!rendered.contains("Configured Issuer"));
    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_auth_status_gcp_iam_live_tokeninfo() {
    use wiremock::matchers::body_string_contains;

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tokeninfo"))
        .and(body_string_contains("access_token=gcp-status-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sub": "109876543210",
            "email": "etl@my-proj.iam.gserviceaccount.com",
            "email_verified": "true"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let tokeninfo_url = format!("{}/tokeninfo", mock_server.uri());
    let _guard = EnvVarGuard::set(&[("HOLONOMY_GCP_TOKENINFO_URL", &tokeninfo_url)]);

    let mut config = holonomy_core::config::resolver::ResolvedConfiguration::default();
    config.auth.provider = "gcp_iam".to_string();
    config.kms.credential = "gcp-status-token".to_string();

    let report = crate::cmd_auth::inspect_auth_status_with_config(&config).await;
    assert_eq!(report.provider, "gcp_iam");
    assert_eq!(report.source.as_deref(), Some("cloud_iam (gcp_iam)"));
    assert_eq!(
        report.email.as_deref(),
        Some("etl@my-proj.iam.gserviceaccount.com")
    );
    assert!(
        report
            .principals
            .contains(&"etl@my-proj.iam.gserviceaccount.com".to_string())
    );
    assert!(report.principals.contains(&"109876543210".to_string()));
    assert!(report.validation_status.contains("OK"));

    let rendered = crate::cmd_auth::format_auth_status(&report);
    assert!(rendered.contains("gcp_iam"));
    assert!(rendered.contains("etl@my-proj.iam.gserviceaccount.com"));
    assert!(!rendered.contains("Configured Issuer"));
    mock_server.verify().await;
}

#[tokio::test]
#[serial]
async fn test_auth_status_and_login_handle_invalid_provider_and_cloud_iam_guard() {
    let mut bad_cfg = holonomy_core::config::resolver::ResolvedConfiguration::default();
    bad_cfg.auth.provider = "aws".to_string();
    let bad_report = crate::cmd_auth::inspect_auth_status_with_config(&bad_cfg).await;
    assert!(
        bad_report
            .validation_status
            .contains("Unsupported identity_provider 'aws'"),
        "{}",
        bad_report.validation_status
    );

    let mut aws_cfg = holonomy_core::config::resolver::ResolvedConfiguration::default();
    aws_cfg.auth.provider = "aws_iam".to_string();
    let login_err = crate::cmd_auth::perform_login_with_config(&aws_cfg)
        .await
        .unwrap_err()
        .to_string();
    assert!(login_err.contains("aws sso login"), "{}", login_err);
}
