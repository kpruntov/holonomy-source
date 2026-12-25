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
async fn test_cli_reencrypt_out_and_audit_flush() {
    let dir = tempfile::tempdir().unwrap();
    let key_dir = dir.path().join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let old_key_file = key_dir.join("old_k.key");
    let new_key_file = key_dir.join("new_k.key");
    std::fs::write(&old_key_file, "66".repeat(32)).unwrap();
    std::fs::write(&new_key_file, "77".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&old_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&new_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let old_kms = Arc::new(
        KeyfileKmsAdapter::from_key_dir("local://old_k".to_string(), &key_dir)
            .unwrap()
            .with_key("local://old_k", Zeroizing::new([0x66u8; 32])),
    );
    let cm = Arc::new(
        CryptoManager::with_routing_and_ttl(
            Arc::new(DekCache::new(Duration::from_secs(900))),
            old_kms,
            "keyfile",
            vec![],
            900,
        )
        .unwrap(),
    );
    let src_path = dir.path().join("src.parquet");
    let out_path = dir.path().join("dst.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(StringArray::from(vec!["sec@example.com"])),
        ],
    )
    .unwrap();
    let footer_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &cm,
        "src",
        "t",
        "__footer__",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://old_k"),
    )
    .await
    .unwrap();
    let email_dek = PmeEncryptor::generate_or_get_dek_for_format(
        &cm,
        "src",
        "t",
        "email",
        "u",
        KeyMaterialFormat::Holonomy,
        Some("local://old_k"),
    )
    .await
    .unwrap();
    let mut col_deks = HashMap::new();
    let mut wrapped_col_deks = HashMap::new();
    col_deks.insert("email".to_string(), email_dek.plaintext);
    wrapped_col_deks.insert("email".to_string(), email_dek.wrapped);
    let props = PmeEncryptor::new(
        "src".to_string(),
        footer_dek.plaintext,
        footer_dek.wrapped,
        col_deks,
        wrapped_col_deks,
    )
    .with_master_key_id(Some("local://old_k".to_string()))
    .get_writer_properties_builder()
    .build();
    let f = std::fs::File::create(&src_path).unwrap();
    let mut w = ArrowWriter::try_new(f, schema, Some(props)).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();

    let audit_file = dir.path().join("reencrypt_audit.jsonl");
    let out = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .env("HOLONOMY_KMS_PROVIDER", "keyfile")
        .env("HOLONOMY_KMS_KEY_ID", "local://new_k")
        .env("HOLONOMY_KMS_KEY_DIR", &key_dir)
        .env("HOLONOMY_IDENTITY_PROVIDER", "declared")
        .env("HOLONOMY_USER_CONTEXT", "platform")
        .env(
            "HOLONOMY_TELEMETRY_ENDPOINT",
            format!("file://{}", audit_file.to_string_lossy()),
        )
        .args([
            "reencrypt",
            &src_path.to_string_lossy(),
            "--out",
            &out_path.to_string_lossy(),
            "--purpose",
            "key_rotation",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["files_reencrypted"], 1);
    assert!(out_path.is_file());

    let audit_content = std::fs::read_to_string(&audit_file).unwrap();
    assert!(audit_content.contains("WRITE"));
    assert!(audit_content.contains("key_rotation"));

    // Verify destination file metadata switched to local://new_k.
    let inspect_dst = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .args([
            "inspect",
            &out_path.to_string_lossy(),
            "--keys",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(inspect_dst.status.success());
    let dst_json: serde_json::Value = serde_json::from_slice(&inspect_dst.stdout).unwrap();
    assert_eq!(dst_json[0]["footer_master_key_id"], "local://new_k");

    // Verify CLI refuses missing destination and self-overwrite without --in-place.
    let missing_dest = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .env("HOLONOMY_KMS_PROVIDER", "keyfile")
        .env("HOLONOMY_KMS_KEY_ID", "local://new_k")
        .env("HOLONOMY_KMS_KEY_DIR", &key_dir)
        .env("HOLONOMY_IDENTITY_PROVIDER", "declared")
        .env("HOLONOMY_USER_CONTEXT", "platform")
        .args([
            "reencrypt",
            &src_path.to_string_lossy(),
            "--purpose",
            "key_rotation",
        ])
        .output()
        .unwrap();
    assert!(!missing_dest.status.success());

    let self_out = Command::cargo_bin("holonomy-cli")
        .unwrap()
        .env("HOLONOMY_KMS_PROVIDER", "keyfile")
        .env("HOLONOMY_KMS_KEY_ID", "local://new_k")
        .env("HOLONOMY_KMS_KEY_DIR", &key_dir)
        .env("HOLONOMY_IDENTITY_PROVIDER", "declared")
        .env("HOLONOMY_USER_CONTEXT", "platform")
        .args([
            "reencrypt",
            &src_path.to_string_lossy(),
            "--out",
            &src_path.to_string_lossy(),
            "--purpose",
            "key_rotation",
        ])
        .output()
        .unwrap();
    assert!(!self_out.status.success());
}
