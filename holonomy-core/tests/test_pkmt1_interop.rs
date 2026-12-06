use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use base64::Engine;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::{
    KeyMaterialError, KeyMaterialFormat, emit_holonomy_key_material, emit_pkmt1_key_material,
    parse_key_material,
};
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::ingestion::s3_client::{IngestionProvider, S3Client, VendedStorageCredentials};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::manager::governance_manager::{GovernanceManager, SchemaRegistryProvider};
use holonomy_core::manager::policy_manager::{
    PolicyError, PolicyManager, PolicyProvider, TableEncryptionMode,
};
use holonomy_core::policy::manifest::{PolicyEnvelope, PolicyLevel};
use holonomy_core::policy::s3_provider::S3PolicyProvider;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::metadata::ParquetMetaDataReader;
use rand_core::OsRng;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use zeroize::Zeroizing;

struct EchoKmsProvider;

#[async_trait::async_trait]
impl KmsProvider for EchoKmsProvider {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        let rest = wrapped_dek_ciphertext
            .strip_prefix(b"wrapped:")
            .ok_or_else(|| CryptoError::KmsFailed("Missing wrapped prefix".into()))?;
        Ok(rest.to_vec())
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = b"wrapped:".to_vec();
        out.extend_from_slice(key);
        Ok(out)
    }
}

struct MapPolicyProvider {
    entries: HashMap<String, Vec<(PolicyLevel, String)>>,
}

impl PolicyProvider for MapPolicyProvider {
    fn discover_policies(&self, target: &str) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
        self.entries
            .get(target)
            .cloned()
            .ok_or_else(|| PolicyError::DiscoveryFailed(target.to_string()))
    }
}

struct MapContractProvider {
    entries: HashMap<String, String>,
}

impl SchemaRegistryProvider for MapContractProvider {
    fn resolve_contract(&self, target: &str) -> Option<String> {
        self.entries.get(target).cloned()
    }
}

fn sign_policy_envelope(signing_key: &SigningKey, manifest_json: serde_json::Value) -> String {
    let payload = serde_json::to_string(&manifest_json).unwrap();
    let signature = signing_key.sign(payload.as_bytes());
    let envelope = PolicyEnvelope {
        signature: hex::encode(signature.to_bytes()),
        payload,
    };
    serde_json::to_string(&envelope).unwrap()
}

#[test]
fn test_pkmt1_parse_and_emit_variants() {
    let raw_wrapped = b"wrapped-secret-key-bytes";
    let b64_wrapped = base64::engine::general_purpose::STANDARD.encode(raw_wrapped);

    // 1. Holonomy native JSON envelope
    let holonomy_bytes = emit_holonomy_key_material(raw_wrapped, "analytics.users", "email");
    let parsed_holonomy = parse_key_material(&holonomy_bytes).unwrap();
    assert_eq!(parsed_holonomy.format, KeyMaterialFormat::Holonomy);
    assert_eq!(parsed_holonomy.wrapped_dek_b64, b64_wrapped);
    let aad = parsed_holonomy.aad.expect("Holonomy AAD should be present");
    assert_eq!(
        aad.get("dataset").map(String::as_str),
        Some("analytics.users")
    );
    assert_eq!(aad.get("column").map(String::as_str), Some("email"));

    // 2. Standard Apache Parquet PKMT1 footer & column envelopes
    let pkmt1_footer = emit_pkmt1_key_material(
        raw_wrapped,
        "arn:aws:kms:us-east-1:123456789012:key/test-key",
        true,
    );
    let parsed_footer = parse_key_material(&pkmt1_footer).unwrap();
    assert_eq!(parsed_footer.format, KeyMaterialFormat::Pkmt1);
    assert_eq!(parsed_footer.wrapped_dek_b64, b64_wrapped);
    assert_eq!(
        parsed_footer.master_key_id.as_deref(),
        Some("arn:aws:kms:us-east-1:123456789012:key/test-key")
    );
    assert_eq!(parsed_footer.is_footer_key, Some(true));

    // 3. Reject doubleWrapping=true fail-closed
    let double_wrapped = json!({
        "keyMaterialType": "PKMT1",
        "keyMaterialInternalStorage": true,
        "isFooterKey": false,
        "doubleWrapping": true,
        "masterKeyID": "kek-1",
        "wrappedDEK": b64_wrapped
    })
    .to_string();
    assert_eq!(
        parse_key_material(double_wrapped.as_bytes()),
        Err(KeyMaterialError::UnsupportedDoubleWrapping)
    );

    // 4. Legacy raw base64 fallback
    let parsed_legacy = parse_key_material(b64_wrapped.as_bytes()).unwrap();
    assert_eq!(parsed_legacy.format, KeyMaterialFormat::Holonomy);
    assert_eq!(parsed_legacy.wrapped_dek_b64, b64_wrapped);
    assert!(parsed_legacy.aad.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pkmt1_parquet_pme_write_and_read_roundtrip() {
    let kms_provider = Arc::new(EchoKmsProvider);
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        kms_provider.clone(),
    ));

    let footer_dek = Zeroizing::new(b"0123456789abcdef".to_vec());
    let col_dek = Zeroizing::new(b"fedcba9876543210".to_vec());
    let wrapped_footer_dek = crypto_manager.wrap_key(&footer_dek, None).await.unwrap();
    let wrapped_col_dek = crypto_manager.wrap_key(&col_dek, None).await.unwrap();

    let mut column_deks = HashMap::new();
    column_deks.insert("email".to_string(), col_dek);
    let mut wrapped_column_deks = HashMap::new();
    wrapped_column_deks.insert("email".to_string(), wrapped_col_dek);

    let encryptor = PmeEncryptor::new(
        "warehouse.analytics.users".to_string(),
        footer_dek,
        wrapped_footer_dek,
        column_deks,
        wrapped_column_deks,
    )
    .with_pkmt1_master_key_id("arn:aws:kms:us-east-1:123456789012:key/iceberg-key");

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1, 2, 3])),
            Arc::new(StringArray::from(vec![
                "alice@example.com",
                "bob@example.com",
                "carol@example.com",
            ])),
        ],
    )
    .unwrap();

    let mut parquet_buf = Vec::new();
    let props = encryptor.get_writer_properties_builder().build();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_buf, schema, Some(props)).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    let parquet_bytes = Bytes::from(parquet_buf);

    // Plaintext footer must remain inspectable without decryption keys for Iceberg file stats
    let metadata_no_keys = ParquetMetaDataReader::new()
        .parse_and_finish(&parquet_bytes)
        .expect("Plaintext footer should be readable without KMS keys");
    assert_eq!(metadata_no_keys.file_metadata().num_rows(), 3);

    let row_group = metadata_no_keys.row_group(0);
    let email_col_meta = row_group.column(1);
    let crypto_meta = email_col_meta
        .crypto_metadata()
        .expect("Email column must carry PME crypto metadata");
    let key_meta_bytes = match crypto_meta {
        parquet::file::column_crypto_metadata::ColumnCryptoMetaData::ENCRYPTION_WITH_COLUMN_KEY(
            meta,
        ) => meta
            .key_metadata
            .as_ref()
            .expect("Column key_metadata must exist"),
        other => panic!("Unexpected crypto metadata variant: {:?}", other),
    };
    let parsed_col_km = parse_key_material(key_meta_bytes).unwrap();
    assert_eq!(parsed_col_km.format, KeyMaterialFormat::Pkmt1);
    assert_eq!(
        parsed_col_km.master_key_id.as_deref(),
        Some("arn:aws:kms:us-east-1:123456789012:key/iceberg-key")
    );

    // Full read decryption round-trip via ParquetKmsBridge
    let decryption_props = crypto_manager
        .get_decryption_properties(None, None)
        .unwrap();
    let reader_options =
        ArrowReaderOptions::new().with_file_decryption_properties(decryption_props);
    let reader =
        ParquetRecordBatchReaderBuilder::try_new_with_options(parquet_bytes, reader_options)
            .unwrap()
            .build()
            .unwrap();

    let batches: Vec<RecordBatch> = reader.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].num_rows(), 3);
    let emails = batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(emails.value(0), "alice@example.com");
    assert_eq!(emails.value(2), "carol@example.com");
}

#[tokio::test]
async fn test_vended_sts_credentials_sign_security_token() {
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock("GET", "/test-bucket/warehouse/db/users/data/00000.parquet")
        .match_header("x-amz-security-token", "vended-sts-token-123")
        .match_header(
            "authorization",
            mockito::Matcher::Regex("x-amz-security-token".to_string()),
        )
        .with_status(200)
        .with_body(b"PAR1test")
        .create_async()
        .await;

    let vended = VendedStorageCredentials {
        access_key_id: "ASIAIOSFODNN7EXAMPLE".to_string(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        session_token: Some("vended-sts-token-123".to_string()),
        endpoint: Some(server.url()),
        region: Some("us-east-1".to_string()),
    };

    let client = S3Client::from_vended_credentials(&vended);
    let data = client
        .fetch_entire_file("s3://test-bucket/warehouse/db/users/data/00000.parquet")
        .await
        .expect("Vended S3 request should succeed");

    assert_eq!(data.as_ref(), b"PAR1test");
    mock.assert_async().await;
}

#[test]
fn test_table_scoped_policy_and_contract_resolution() {
    // 1. S3PolicyProvider hierarchy keys from normalized table policy target
    let nested_keys = S3PolicyProvider::policy_keys_for_target(
        &PolicyManager::table_policy_target("s3://bucket/warehouse/db/users/"),
    );
    assert_eq!(
        nested_keys,
        vec![
            (
                PolicyLevel::Global,
                "holonomy_master_policy.json".to_string()
            ),
            (
                PolicyLevel::Domain,
                "warehouse/holonomy_policy.json".to_string()
            ),
            (
                PolicyLevel::Local,
                "warehouse/db/users/holonomy_policy.json".to_string()
            ),
        ]
    );

    let shallow_keys = S3PolicyProvider::policy_keys_for_target(
        &PolicyManager::table_policy_target("s3://bucket/users"),
    );
    assert_eq!(
        shallow_keys,
        vec![
            (
                PolicyLevel::Global,
                "holonomy_master_policy.json".to_string()
            ),
            (
                PolicyLevel::Domain,
                "users/holonomy_policy.json".to_string()
            ),
        ]
    );

    // 2. Signed policy resolution & fail-closed vs explicit soft-migration classification
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let required_env = sign_policy_envelope(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {},
            "encryption": { "required_tags": ["pii"], "required_columns": ["ssn"] }
        }),
    );
    let soft_env = sign_policy_envelope(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {}
        }),
    );
    let forged_key = SigningKey::generate(&mut csprng);
    let forged_env = sign_policy_envelope(
        &forged_key,
        json!({
            "version": "1.0",
            "roles": {}
        }),
    );

    let mut policy_entries = HashMap::new();
    policy_entries.insert(
        "s3://bucket/warehouse/db/users/__table__".to_string(),
        vec![(PolicyLevel::Local, required_env)],
    );
    policy_entries.insert(
        "analytics.events/__table__".to_string(),
        vec![(PolicyLevel::Local, soft_env)],
    );
    policy_entries.insert(
        "s3://bucket/warehouse/db/forged/__table__".to_string(),
        vec![(PolicyLevel::Local, forged_env)],
    );

    let policy_manager = PolicyManager::with_public_key(
        Arc::new(MapPolicyProvider {
            entries: policy_entries,
        }),
        verifying_key.to_bytes(),
    );

    let (_, mode_required) = policy_manager
        .resolve_table_scoped_policy("s3://bucket/warehouse/db/users/", Some("db.users"))
        .unwrap();
    assert_eq!(mode_required, TableEncryptionMode::Required);

    // Falls back from undiscovered location to table identifier
    let (_, mode_soft) = policy_manager
        .resolve_table_scoped_policy(
            "s3://bucket/warehouse/analytics/events",
            Some("analytics.events"),
        )
        .unwrap();
    assert_eq!(mode_soft, TableEncryptionMode::ExplicitSoftMigration);

    // Forged signature MUST fail closed without falling back
    let forged_err = policy_manager
        .resolve_table_scoped_policy("s3://bucket/warehouse/db/forged", Some("analytics.events"))
        .unwrap_err();
    assert_eq!(forged_err, PolicyError::InvalidSignature);

    // 3. Table-scoped data contract resolution
    let mut contract_entries = HashMap::new();
    contract_entries.insert(
        "s3://bucket/warehouse/db/users".to_string(),
        r#"{"dataset":"users","columns":[]}"#.to_string(),
    );
    contract_entries.insert(
        "iceberg://analytics.events".to_string(),
        r#"{"dataset":"events","columns":[]}"#.to_string(),
    );

    let governance = GovernanceManager::new(Arc::new(MapContractProvider {
        entries: contract_entries,
    }));

    assert_eq!(
        governance
            .resolve_table_contract("db.users", Some("s3://bucket/warehouse/db/users/"))
            .as_deref(),
        Some(r#"{"dataset":"users","columns":[]}"#)
    );
    assert_eq!(
        governance
            .resolve_table_contract("analytics.events", None)
            .as_deref(),
        Some(r#"{"dataset":"events","columns":[]}"#)
    );
}
