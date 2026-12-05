use assert_cmd::Command;
use base64::Engine;
use predicates::prelude::*;
use std::io::Write;
use tempfile::NamedTempFile;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn test_cli_contract_publish_uploads_base64_key_to_s3() {
    let mock_server = MockServer::start().await;

    let target_uri = "s3://raw-bucket/events/users.parquet";
    let expected_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target_uri.as_bytes());
    let expected_key = format!("{}.json", expected_b64);
    let expected_path = format!("/test-registry-bucket/{}", expected_key);

    let contract_json = r#"{
        "name": "s3://raw-bucket/events/users.parquet",
        "version": "1.0",
        "columns": [
            { "name": "id", "type": "int32", "required": true },
            { "name": "email", "type": "string", "required": true, "tags": ["pii"] }
        ]
    }"#;

    Mock::given(method("PUT"))
        .and(path(expected_path.as_str()))
        .respond_with(ResponseTemplate::new(200).insert_header("ETag", "\"contract-etag-1\""))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(contract_json.as_bytes()).unwrap();
    let file_path = temp_file.path().to_str().unwrap().to_string();

    let mut cmd = Command::cargo_bin("holonomy-cli").unwrap();
    cmd.env("HOLONOMY_STORAGE_ENDPOINT", mock_server.uri())
        .env("HOLONOMY_STORAGE_REGION", "us-east-1")
        .env("HOLONOMY_POLICY_BUCKET", "test-registry-bucket")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .arg("contract")
        .arg("publish")
        .arg(target_uri)
        .arg("--file")
        .arg(&file_path);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains(expected_key.as_str()));

    mock_server.verify().await;
}

#[tokio::test]
async fn test_cli_contract_publish_rejects_invalid_contract_json() {
    let mock_server = MockServer::start().await;

    // Must not issue any S3 requests when contract JSON fails validation
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock_server)
        .await;

    let mut temp_file = NamedTempFile::new().unwrap();
    temp_file.write_all(b"{ not valid contract json").unwrap();
    let file_path = temp_file.path().to_str().unwrap().to_string();

    let mut cmd = Command::cargo_bin("holonomy-cli").unwrap();
    cmd.env("HOLONOMY_STORAGE_ENDPOINT", mock_server.uri())
        .env("HOLONOMY_STORAGE_REGION", "us-east-1")
        .env("HOLONOMY_POLICY_BUCKET", "test-registry-bucket")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .arg("contract")
        .arg("publish")
        .arg("s3://raw-bucket/invalid.parquet")
        .arg("--file")
        .arg(&file_path);

    cmd.assert()
        .failure()
        .stderr(predicate::str::contains("Invalid contract JSON"));

    mock_server.verify().await;
}
