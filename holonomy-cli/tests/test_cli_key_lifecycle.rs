use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use assert_cmd::Command;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::KeyMaterialFormat;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::local_kms::keyfile::KeyfileKmsAdapter;
use holonomy_core::manager::crypto_manager::CryptoManager;
use parquet::arrow::ArrowWriter;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

#[tokio::test]
async fn test_cli_inspect_keys_and_verify_erasure_flush_audit() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_hex = "55".repeat(32);
    let key_file = key_dir.join("retired.key");
    std::fs::write(&key_file, &key_hex).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let key_bytes = Zeroizing::new([0x55u8; 32]);
    let kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://retired".to_string(), &key_dir)
            .unwrap()
            .with_key("local://retired", key_bytes),
    );
    let cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );

    let parquet_path = dir.path().join("sample.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["a@example.com"])),
        ],
    )
    .unwrap();
    let footer_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &cm,
        "sample",
        "t",
        "__footer__",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://retired"),
    )
    .await
    .unwrap();
    let email_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &cm,
        "sample",
        "t",
        "email",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://retired"),
    )
    .await
    .unwrap();
    let mut col_deks = HashMap::new();
    let mut wrapped_col_deks = HashMap::new();
    col_deks.insert("email".to_string(), email_dek.plaintext);
    wrapped_col_deks.insert("email".to_string(), email_dek.wrapped);
    let props = PmeEncryptor::new(
        "sample".to_string(),
        footer_dek.plaintext,
        footer_dek.wrapped,
        col_deks,
        wrapped_col_deks,
    )
    .with_master_key_id(Some("local://retired".to_string()))
    .get_writer_properties_builder()
    .build();
    let f = std::fs::File::create(&parquet_path).unwrap();
    let mut w = ArrowWriter::try_new(f, schema, Some(props)).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();

    // 1. holonomy inspect --keys --format json (works with zero KMS config).
    let inspect_out = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .args([
            "inspect",
            &parquet_path.to_string_lossy(),
            "--keys",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let json_val: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(json_val[0]["footer_key_format"], "holonomy_v2");
    assert_eq!(json_val[0]["footer_master_key_id"], "local://retired");

    // 2. Delete the key file so key is truly retired; verify-erasure passes and flushes SHRED audit.
    std::fs::remove_file(&key_file).unwrap();
    let empty_key_dir = dir.path().join("empty_keys");
    std::fs::create_dir_all(&empty_key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty_key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let audit_file = dir.path().join("audit.jsonl");

    let verify_out = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .env("HOLONOMY_KMS_PROVIDER", "keyfile")
        .env("HOLONOMY_KMS_KEY_ID", "local://other")
        .env("HOLONOMY_KMS_KEY_DIR", &empty_key_dir)
        .env("HOLONOMY_IDENTITY_PROVIDER", "declared")
        .env("HOLONOMY_USER_CONTEXT", "compliance")
        .env(
            "HOLONOMY_TELEMETRY_ENDPOINT",
            format!("file://{}", audit_file.to_string_lossy()),
        )
        .args([
            "verify-erasure",
            &parquet_path.to_string_lossy(),
            "--purpose",
            "gdpr_erasure",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(report["passed"], true);

    let audit_content = std::fs::read_to_string(&audit_file).unwrap();
    assert!(audit_content.contains("SHRED"));
    assert!(audit_content.contains("gdpr_erasure"));
}
