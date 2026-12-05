// @trace TASK-064
// @trace FR-002
use base64::{Engine as _, engine::general_purpose::STANDARD as base64_standard};
use holonomy_core::adapters::gcp::GcpAdapter;
use holonomy_core::manager::crypto_manager::KmsProvider;
use mockito::Server;

#[tokio::test]
async fn test_gcp_kms_mock_server() {
    let mut server = Server::new_async().await;
    let endpoint_url = server.url();

    // Implement dummy token provider
    struct DummyProvider;
    #[async_trait::async_trait]
    impl gcp_auth::TokenProvider for DummyProvider {
        async fn token(
            &self,
            _scopes: &[&str],
        ) -> Result<std::sync::Arc<gcp_auth::Token>, gcp_auth::Error> {
            let s = r#"{"access_token":"dummy-token","expires_in":3600}"#;
            let token: gcp_auth::Token = serde_json::from_str(s).unwrap();
            Ok(std::sync::Arc::new(token))
        }
        async fn project_id(&self) -> Result<std::sync::Arc<str>, gcp_auth::Error> {
            Ok("dummy-project".into())
        }
    }

    let key_name = "projects/test/locations/global/keyRings/test/cryptoKeys/test-key";

    let adapter = GcpAdapter::new_with_provider(
        key_name.to_string(),
        endpoint_url,
        std::sync::Arc::new(DummyProvider),
    );

    let plaintext = b"secret dek payload";
    let mock_ciphertext_b64 = "bW9ja19jaXBoZXJ0ZXh0";

    let mut ctx = std::collections::BTreeMap::new();
    ctx.insert("purpose".to_string(), "test".to_string());
    let expected_aad_b64 =
        base64_standard.encode(serde_json::to_string(&ctx).unwrap().as_bytes());

    let mut wrong_ctx = std::collections::BTreeMap::new();
    wrong_ctx.insert("purpose".to_string(), "wrong".to_string());
    let wrong_aad_b64 =
        base64_standard.encode(serde_json::to_string(&wrong_ctx).unwrap().as_bytes());

    // Mock encrypt endpoint matching expected AAD
    let encrypt_mock = server
        .mock("POST", format!("/v1/{}:encrypt", key_name).as_str())
        .match_body(mockito::Matcher::Regex(format!(
            r#""additional_authenticated_data"\s*:\s*"{}""#,
            regex::escape(&expected_aad_b64)
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(r#"{{"ciphertext": "{}"}}"#, mock_ciphertext_b64))
        .create_async()
        .await;

    // Mock decrypt endpoint matching expected AAD
    let decrypt_mock = server
        .mock("POST", format!("/v1/{}:decrypt", key_name).as_str())
        .match_body(mockito::Matcher::Regex(format!(
            r#""additional_authenticated_data"\s*:\s*"{}""#,
            regex::escape(&expected_aad_b64)
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"plaintext": "{}"}}"#,
            base64_standard.encode(plaintext)
        ))
        .create_async()
        .await;

    // Mock decrypt rejection on AAD mismatch or revoked key
    let decrypt_fail_mock = server
        .mock("POST", format!("/v1/{}:decrypt", key_name).as_str())
        .match_body(mockito::Matcher::Regex(format!(
            r#""additional_authenticated_data"\s*:\s*"{}""#,
            regex::escape(&wrong_aad_b64)
        )))
        .with_status(403)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":{"code":403,"message":"AAD mismatch or key revoked"}}"#)
        .create_async()
        .await;

    // Test wrap_key
    let wrapped = adapter
        .wrap_key(plaintext, Some(&ctx))
        .await
        .expect("Failed wrap_key");
    assert_eq!(wrapped, mock_ciphertext_b64.as_bytes());

    // Test decrypt_dek with valid AAD
    let decrypted = adapter
        .decrypt_dek(&wrapped, Some(&ctx))
        .await
        .expect("Failed decrypt_dek");
    assert_eq!(decrypted, plaintext);

    // Test decrypt_dek fails cleanly on AAD mismatch / revocation
    let mismatch_res = adapter.decrypt_dek(&wrapped, Some(&wrong_ctx)).await;
    assert!(matches!(
        mismatch_res,
        Err(holonomy_core::manager::crypto_manager::CryptoError::KmsFailed(_))
    ));

    encrypt_mock.assert_async().await;
    decrypt_mock.assert_async().await;
    decrypt_fail_mock.assert_async().await;
}

#[tokio::test]
async fn test_gcp_kms_static_bearer_token_and_token_file_fallback() {
    use std::io::Write;

    let mut server = Server::new_async().await;
    let endpoint_url = server.url();
    let key_name = "projects/test/locations/global/keyRings/test/cryptoKeys/test-key";

    let raw_token_mock = server
        .mock("POST", format!("/v1/{}:encrypt", key_name).as_str())
        .match_header("authorization", "Bearer raw-test-token")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"ciphertext": "d3JhcHBlZF9yYXc="}"#)
        .expect(1)
        .create_async()
        .await;

    let adapter_raw = GcpAdapter::new_with_credentials(
        key_name.to_string(),
        Some(endpoint_url.clone()),
        Some("raw-test-token"),
        None,
    )
    .await
    .expect("Static bearer token initialization should succeed");

    let wrapped_raw = adapter_raw
        .wrap_key(b"dek-raw", None)
        .await
        .expect("wrap_key with static bearer token should succeed");
    assert_eq!(wrapped_raw, b"d3JhcHBlZF9yYXc=");
    raw_token_mock.assert_async().await;

    let mut token_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(token_file, "file-test-token").unwrap();
    let token_path = token_file.path().to_str().unwrap().to_string();

    let file_token_mock = server
        .mock("POST", format!("/v1/{}:encrypt", key_name).as_str())
        .match_header("authorization", "Bearer file-test-token")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"ciphertext": "d3JhcHBlZF9maWxl"}"#)
        .expect(1)
        .create_async()
        .await;

    let adapter_file = GcpAdapter::new_with_credentials(
        key_name.to_string(),
        Some(endpoint_url),
        None,
        Some(&token_path),
    )
    .await
    .expect("Token file initialization should succeed");

    let wrapped_file = adapter_file
        .wrap_key(b"dek-file", None)
        .await
        .expect("wrap_key with token file should succeed");
    assert_eq!(wrapped_file, b"d3JhcHBlZF9maWxl");
    file_token_mock.assert_async().await;
}
