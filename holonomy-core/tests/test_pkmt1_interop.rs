use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use base64::Engine;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pkmt1::{
    KeyMaterialError, KeyMaterialFormat, emit_holonomy_key_material, emit_pkmt1_key_material,
    emit_pkmt1_key_material_with_encoding, parse_key_material,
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
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

struct StrictAadKmsProvider {
    seen_decrypt_key_ids: std::sync::Mutex<Vec<Option<String>>>,
}

impl StrictAadKmsProvider {
    fn new() -> Self {
        Self {
            seen_decrypt_key_ids: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl KmsProvider for StrictAadKmsProvider {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.decrypt_dek_with_key_id(wrapped_dek_ciphertext, context, None)
            .await
    }

    async fn wrap_key(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.wrap_key_with_key_id(key, context, None).await
    }

    async fn decrypt_dek_with_key_id(
        &self,
        wrapped_dek_ciphertext: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.seen_decrypt_key_ids
            .lock()
            .unwrap()
            .push(master_key_id.map(str::to_string));

        let envelope: serde_json::Value = serde_json::from_slice(wrapped_dek_ciphertext)
            .map_err(|e| CryptoError::KmsFailed(e.to_string()))?;
        let expected_ctx: Option<BTreeMap<String, String>> =
            serde_json::from_value(envelope["ctx"].clone())
                .map_err(|e| CryptoError::KmsFailed(e.to_string()))?;
        if expected_ctx.as_ref() != context {
            return Err(CryptoError::KmsFailed(format!(
                "AAD mismatch: expected {:?}, got {:?}",
                expected_ctx, context
            )));
        }
        let expected_kid = envelope["kid"].as_str();
        if expected_kid != master_key_id {
            return Err(CryptoError::KmsFailed(format!(
                "masterKeyID mismatch: expected {:?}, got {:?}",
                expected_kid, master_key_id
            )));
        }
        let b64_key = envelope["key"]
            .as_str()
            .ok_or_else(|| CryptoError::KmsFailed("Missing key field".into()))?;
        base64::engine::general_purpose::STANDARD
            .decode(b64_key)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    async fn wrap_key_with_key_id(
        &self,
        key: &[u8],
        context: Option<&BTreeMap<String, String>>,
        master_key_id: Option<&str>,
    ) -> Result<Vec<u8>, CryptoError> {
        let payload = json!({
            "ctx": context,
            "kid": master_key_id,
            "key": base64::engine::general_purpose::STANDARD.encode(key),
        });
        Ok(serde_json::to_vec(&payload).unwrap())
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
    let footer_json: serde_json::Value = serde_json::from_slice(&pkmt1_footer).unwrap();
    assert_eq!(footer_json["internalStorage"].as_bool(), Some(true));
    assert_eq!(footer_json["kmsInstanceID"].as_str(), Some("DEFAULT"));
    assert_eq!(footer_json["kmsInstanceURL"].as_str(), Some("DEFAULT"));
    let parsed_footer = parse_key_material(&pkmt1_footer).unwrap();
    assert_eq!(parsed_footer.format, KeyMaterialFormat::Pkmt1);
    assert_eq!(parsed_footer.wrapped_dek_b64, b64_wrapped);
    assert_eq!(
        parsed_footer.master_key_id.as_deref(),
        Some("arn:aws:kms:us-east-1:123456789012:key/test-key")
    );
    assert_eq!(parsed_footer.is_footer_key, Some(true));

    // 3. Reject doubleWrapping=true, non-boolean doubleWrapping, and external storage fail-closed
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

    let external_storage = json!({
        "keyMaterialType": "PKMT1",
        "keyMaterialInternalStorage": false,
        "isFooterKey": false,
        "doubleWrapping": false,
        "masterKeyID": "kek-1",
        "wrappedDEK": b64_wrapped
    })
    .to_string();
    assert_eq!(
        parse_key_material(external_storage.as_bytes()),
        Err(KeyMaterialError::UnsupportedExternalStorage)
    );

    let std_external_storage = json!({
        "keyMaterialType": "PKMT1",
        "internalStorage": false,
        "isFooterKey": false,
        "doubleWrapping": false,
        "masterKeyID": "kek-1",
        "wrappedDEK": b64_wrapped
    })
    .to_string();
    assert_eq!(
        parse_key_material(std_external_storage.as_bytes()),
        Err(KeyMaterialError::UnsupportedExternalStorage)
    );

    let bad_dw_type = json!({
        "keyMaterialType": "PKMT1",
        "keyMaterialInternalStorage": true,
        "doubleWrapping": "yes",
        "wrappedDEK": b64_wrapped
    })
    .to_string();
    assert!(matches!(
        parse_key_material(bad_dw_type.as_bytes()),
        Err(KeyMaterialError::InvalidJson(_))
    ));

    // 3b. Reject conflicting dual storage keys, missing storage keys, keyReference, bad/missing masterKeyID, wrappedKEK
    for bad_json in [
        json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "keyMaterialInternalStorage": false,
            "doubleWrapping": false,
            "masterKeyID": "kek-1",
            "wrappedDEK": b64_wrapped
        }),
        json!({
            "keyMaterialType": "PKMT1",
            "doubleWrapping": false,
            "masterKeyID": "kek-1",
            "wrappedDEK": b64_wrapped
        }),
        json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "doubleWrapping": false,
            "masterKeyID": "   ",
            "wrappedDEK": b64_wrapped
        }),
        json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "doubleWrapping": false,
            "wrappedDEK": b64_wrapped
        }),
        json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "isFooterKey": "yes",
            "doubleWrapping": false,
            "masterKeyID": "kek-1",
            "wrappedDEK": b64_wrapped
        }),
        json!({
            "keyMaterialType": "PKMT1",
            "internalStorage": true,
            "doubleWrapping": false,
            "wrappedKEK": "abc",
            "masterKeyID": "kek-1",
            "wrappedDEK": b64_wrapped
        }),
    ] {
        assert!(
            parse_key_material(bad_json.to_string().as_bytes()).is_err(),
            "Expected fail-closed rejection for {:?}",
            bad_json
        );
    }

    // 4. Legacy raw base64 fallback
    let parsed_legacy = parse_key_material(b64_wrapped.as_bytes()).unwrap();
    assert_eq!(parsed_legacy.format, KeyMaterialFormat::Holonomy);
    assert_eq!(parsed_legacy.wrapped_dek_b64, b64_wrapped);
    assert!(parsed_legacy.aad.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pkmt1_gcp_and_vault_single_wire_encoding() {
    use holonomy_core::adapters::gcp::GcpAdapter;
    use holonomy_core::adapters::vault::VaultAdapter;

    struct DummyGcpToken;
    #[async_trait::async_trait]
    impl gcp_auth::TokenProvider for DummyGcpToken {
        async fn token(
            &self,
            _scopes: &[&str],
        ) -> Result<std::sync::Arc<gcp_auth::Token>, gcp_auth::Error> {
            let tok: gcp_auth::Token =
                serde_json::from_str(r#"{"access_token":"dummy","expires_in":3600}"#).unwrap();
            Ok(std::sync::Arc::new(tok))
        }
        async fn project_id(&self) -> Result<std::sync::Arc<str>, gcp_auth::Error> {
            Ok("proj".into())
        }
    }

    let mut server = mockito::Server::new_async().await;
    let gcp_key = "projects/p/locations/global/keyRings/r/cryptoKeys/k";
    let gcp_ciphertext_b64 = "CiQAZ2NwLXNpbmdsZS1iYXNlNjQ=";
    let raw_dek = vec![0x11u8; 16];

    let _gcp_enc = server
        .mock("POST", format!("/v1/{}:encrypt", gcp_key).as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(r#"{{"ciphertext":"{}"}}"#, gcp_ciphertext_b64))
        .create_async()
        .await;
    let _gcp_dec = server
        .mock("POST", format!("/v1/{}:decrypt", gcp_key).as_str())
        .match_body(mockito::Matcher::Regex(format!(
            r#""ciphertext"\s*:\s*"{}""#,
            regex::escape(gcp_ciphertext_b64)
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"plaintext":"{}"}}"#,
            base64::engine::general_purpose::STANDARD.encode(&raw_dek)
        ))
        .create_async()
        .await;

    let gcp = Arc::new(GcpAdapter::new_with_provider(
        gcp_key.to_string(),
        server.url(),
        Arc::new(DummyGcpToken),
    ));
    let gcp_mgr = CryptoManager::new(Arc::new(DekCache::default()), gcp);
    assert!(gcp_mgr.wrapped_dek_is_utf8_wire_string());
    let wrapped_gcp = gcp_mgr
        .wrap_key_with_key_id(&raw_dek, None, Some(gcp_key))
        .await
        .unwrap();
    let pkmt1_gcp = emit_pkmt1_key_material_with_encoding(&wrapped_gcp, gcp_key, false, true);
    let pkmt1_gcp_json: serde_json::Value = serde_json::from_slice(&pkmt1_gcp).unwrap();
    assert_eq!(
        pkmt1_gcp_json["wrappedDEK"].as_str(),
        Some(gcp_ciphertext_b64)
    );
    let parsed_gcp = parse_key_material(&pkmt1_gcp).unwrap();
    let dec_gcp = gcp_mgr
        .unwrap_key_for_format(
            KeyMaterialFormat::Pkmt1,
            &parsed_gcp.wrapped_dek_b64,
            None,
            None,
            parsed_gcp.master_key_id.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(dec_gcp.as_slice(), raw_dek.as_slice());

    // Vault Transit single-string PKMT1 (`vault:v1:...` untouched in wrappedDEK)
    let vault_ct = "vault:v1:singleWireCiphertext";
    let _vault_enc = server
        .mock("POST", "/v1/transit/encrypt/vk")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(r#"{{"data":{{"ciphertext":"{}"}}}}"#, vault_ct))
        .create_async()
        .await;
    let _vault_dec = server
        .mock("POST", "/v1/transit/decrypt/vk")
        .match_body(mockito::Matcher::Regex(format!(
            r#""ciphertext"\s*:\s*"{}""#,
            regex::escape(vault_ct)
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"plaintext":"{}"}}}}"#,
            base64::engine::general_purpose::STANDARD.encode(&raw_dek)
        ))
        .create_async()
        .await;

    let vault = Arc::new(VaultAdapter::new(
        server.url(),
        "vtok".to_string(),
        "vk".to_string(),
    ));
    let vault_mgr = CryptoManager::new(Arc::new(DekCache::default()), vault);
    let wrapped_vault = vault_mgr
        .wrap_key_with_key_id(&raw_dek, None, Some("vk"))
        .await
        .unwrap();
    let pkmt1_vault = emit_pkmt1_key_material_with_encoding(&wrapped_vault, "vk", false, true);
    let pkmt1_vault_json: serde_json::Value = serde_json::from_slice(&pkmt1_vault).unwrap();
    assert_eq!(pkmt1_vault_json["wrappedDEK"].as_str(), Some(vault_ct));
    let parsed_vault = parse_key_material(&pkmt1_vault).unwrap();
    let dec_vault = vault_mgr
        .unwrap_key_for_format(
            KeyMaterialFormat::Pkmt1,
            &parsed_vault.wrapped_dek_b64,
            None,
            None,
            parsed_vault.master_key_id.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(dec_vault.as_slice(), raw_dek.as_slice());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pkmt1_parquet_pme_write_and_read_roundtrip() {
    let kms_provider = Arc::new(StrictAadKmsProvider::new());
    let crypto_manager = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        kms_provider.clone(),
    ));

    let master_key_id = "arn:aws:kms:us-east-1:123456789012:key/iceberg-key";

    // WriteDekCache must isolate Holonomy-wrapped (with AAD) from PKMT1-wrapped (no AAD) DEKs
    let holonomy_cached = PmeEncryptor::generate_or_get_dek_for_format(
        &crypto_manager,
        "warehouse.analytics.users",
        "analytics",
        "email",
        "user1",
        KeyMaterialFormat::Holonomy,
        None,
    )
    .await
    .unwrap();
    let pkmt1_footer_cached = PmeEncryptor::generate_or_get_dek_for_format(
        &crypto_manager,
        "warehouse.analytics.users",
        "analytics",
        "__footer__",
        "user1",
        KeyMaterialFormat::Pkmt1,
        Some(master_key_id),
    )
    .await
    .unwrap();
    let pkmt1_col_cached = PmeEncryptor::generate_or_get_dek_for_format(
        &crypto_manager,
        "warehouse.analytics.users",
        "analytics",
        "email",
        "user1",
        KeyMaterialFormat::Pkmt1,
        Some(master_key_id),
    )
    .await
    .unwrap();
    assert_ne!(
        holonomy_cached.wrapped, pkmt1_col_cached.wrapped,
        "WriteDekCache must not mix Holonomy AAD and PKMT1 envelopes"
    );

    let mut column_deks = HashMap::new();
    column_deks.insert("email".to_string(), pkmt1_col_cached.plaintext);
    let mut wrapped_column_deks = HashMap::new();
    wrapped_column_deks.insert("email".to_string(), pkmt1_col_cached.wrapped);

    let encryptor = PmeEncryptor::new(
        "warehouse.analytics.users".to_string(),
        pkmt1_footer_cached.plaintext,
        pkmt1_footer_cached.wrapped,
        column_deks,
        wrapped_column_deks,
    )
    .with_pkmt1_master_key_id(master_key_id);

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

    // Verify masterKeyID was forwarded into StrictAadKmsProvider on decrypt
    let seen_kids = kms_provider.seen_decrypt_key_ids.lock().unwrap();
    assert!(!seen_kids.is_empty());
    assert!(
        seen_kids
            .iter()
            .all(|k| k.as_deref() == Some("arn:aws:kms:us-east-1:123456789012:key/iceberg-key"))
    );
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
        access_key_id: "test-vended-access-key".to_string(),
        secret_access_key: "test-vended-secret-key".to_string(),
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
    let signing_key = SigningKey::from_bytes(&rand::random());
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
            "roles": {},
            "encryption": { "mode": "guardrail_only" }
        }),
    );
    let empty_enc_env = sign_policy_envelope(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {},
            "encryption": {}
        }),
    );
    let omitted_enc_env = sign_policy_envelope(
        &signing_key,
        json!({
            "version": "1.0",
            "roles": {}
        }),
    );
    let forged_key = SigningKey::from_bytes(&rand::random());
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
    policy_entries.insert(
        "s3://bucket/warehouse/db/empty_enc/__table__".to_string(),
        vec![(PolicyLevel::Local, empty_enc_env)],
    );
    policy_entries.insert(
        "s3://bucket/warehouse/db/omitted_enc/__table__".to_string(),
        vec![(PolicyLevel::Local, omitted_enc_env)],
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

    // Explicit `encryption.mode = "guardrail_only"` falls back from undiscovered location to table identifier
    let (_, mode_guardrail) = policy_manager
        .resolve_table_scoped_policy(
            "s3://bucket/warehouse/analytics/events",
            Some("analytics.events"),
        )
        .unwrap();
    assert_eq!(mode_guardrail, TableEncryptionMode::GuardrailOnly);

    // Empty or omitted encryption blocks MUST classify as Required (fail-closed)
    let (_, mode_empty) = policy_manager
        .resolve_table_scoped_policy("s3://bucket/warehouse/db/empty_enc", None)
        .unwrap();
    assert_eq!(mode_empty, TableEncryptionMode::Required);
    let (_, mode_omitted) = policy_manager
        .resolve_table_scoped_policy("s3://bucket/warehouse/db/omitted_enc", None)
        .unwrap();
    assert_eq!(mode_omitted, TableEncryptionMode::Required);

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

    // 4. Empty discovery (`Ok(vec![])`) must FAIL CLOSED, never synthesize ExplicitSoftMigration
    struct EmptyPolicyProvider;
    impl PolicyProvider for EmptyPolicyProvider {
        fn discover_policies(
            &self,
            _target: &str,
        ) -> Result<Vec<(PolicyLevel, String)>, PolicyError> {
            Ok(vec![])
        }
    }
    let empty_mgr =
        PolicyManager::with_public_key(Arc::new(EmptyPolicyProvider), verifying_key.to_bytes());
    let empty_err = empty_mgr
        .resolve_table_scoped_policy("s3://bucket/warehouse/missing", Some("db.missing"))
        .unwrap_err();
    assert!(matches!(empty_err, PolicyError::DiscoveryFailed(_)));
}

#[test]
#[serial_test::serial]
fn test_vended_credentials_isolate_ambient_endpoint_env() {
    let prev = std::env::var("AWS_ENDPOINT_URL").ok();
    // SAFETY: serial_test guarantees exclusive access within test binary
    unsafe {
        std::env::set_var("AWS_ENDPOINT_URL", "http://127.0.0.1:9999");
    }

    let vended = VendedStorageCredentials {
        access_key_id: "test-vended-access-key".to_string(),
        secret_access_key: "secret".to_string(),
        session_token: Some("tok".to_string()),
        endpoint: None,
        region: Some("us-east-1".to_string()),
    };
    let client = S3Client::from_vended_credentials(&vended);
    let parsed = client
        .parse_url("s3://my-bucket/warehouse/db/tbl/data/00000.parquet")
        .unwrap();

    unsafe {
        if let Some(old) = prev {
            std::env::set_var("AWS_ENDPOINT_URL", old);
        } else {
            std::env::remove_var("AWS_ENDPOINT_URL");
        }
    }

    assert_eq!(
        parsed.http_url,
        "https://my-bucket.s3.us-east-1.amazonaws.com/warehouse/db/tbl/data/00000.parquet"
    );
}
