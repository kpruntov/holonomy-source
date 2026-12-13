use arrow::array::{Float64Array, Int32Array, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use async_trait::async_trait;
use bytes::Bytes;
use holonomy_core::crypto::dek_cache::DekCache;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::ingestion::s3_client::{IngestionError, IngestionProvider};
use holonomy_core::manager::crypto_manager::{CryptoError, CryptoManager, KmsProvider};
use holonomy_core::table::TableError;
use holonomy_core::table::field_mapping::PARQUET_FIELD_ID_META_KEY;
use holonomy_core::table::mor_deletes::{filter_batch_mor_deletes, load_mor_delete_state};
use holonomy_core::table::puffin_dv::encode_puffin_file_with_dv;
use holonomy_core::table::scan_task::{DeleteFileKind, IcebergDeleteFile, IcebergScanTask};
use parquet::arrow::ArrowWriter;
use roaring::RoaringTreemap;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;
use zeroize::Zeroizing;

struct MemoryStorage {
    files: HashMap<String, Bytes>,
}

#[async_trait]
impl IngestionProvider for MemoryStorage {
    async fn fetch_byte_range(
        &self,
        url: &str,
        range: Range<usize>,
    ) -> Result<Bytes, IngestionError> {
        let data = self
            .files
            .get(url)
            .ok_or_else(|| IngestionError::ParseFailed(format!("Not found: {}", url)))?;
        let end = range.end.min(data.len());
        Ok(data.slice(range.start..end))
    }

    async fn fetch_entire_file(&self, url: &str) -> Result<Bytes, IngestionError> {
        self.files
            .get(url)
            .cloned()
            .ok_or_else(|| IngestionError::ParseFailed(format!("Not found: {}", url)))
    }

    async fn fetch_multiple_ranges(
        &self,
        url: &str,
        ranges: Vec<Range<usize>>,
    ) -> Result<Vec<Bytes>, IngestionError> {
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            out.push(self.fetch_byte_range(url, r).await?);
        }
        Ok(out)
    }

    async fn fetch_parquet_metadata(
        &self,
        _url: &str,
        _decryption_props: Option<parquet::encryption::decrypt::FileDecryptionProperties>,
    ) -> Result<parquet::file::metadata::ParquetMetaData, IngestionError> {
        Err(IngestionError::ParseFailed("Unused in test".to_string()))
    }
}

struct ToggleKmsProvider {
    allow_decrypt: bool,
}

#[async_trait]
impl KmsProvider for ToggleKmsProvider {
    async fn decrypt_dek(
        &self,
        wrapped_dek_ciphertext: &[u8],
        _context: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>, CryptoError> {
        if !self.allow_decrypt {
            return Err(CryptoError::KmsFailed("Access denied".to_string()));
        }
        Ok(wrapped_dek_ciphertext
            .strip_prefix(b"wrapped:")
            .unwrap_or(wrapped_dek_ciphertext)
            .to_vec())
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

fn field_with_id(name: &str, dt: DataType, nullable: bool, field_id: i32) -> Field {
    let mut meta = HashMap::new();
    meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), field_id.to_string());
    Field::new(name, dt, nullable).with_metadata(meta)
}

fn write_parquet_bytes(batch: &RecordBatch, encrypt_col: Option<&str>) -> Vec<u8> {
    let mut buf = Vec::new();
    let props = if let Some(col_name) = encrypt_col {
        let mut col_deks = HashMap::new();
        col_deks.insert(
            col_name.to_string(),
            Zeroizing::new(b"fedcba9876543210".to_vec()),
        );
        let mut wrapped_col_deks = HashMap::new();
        wrapped_col_deks.insert(col_name.to_string(), b"wrapped:fedcba9876543210".to_vec());
        PmeEncryptor::new(
            "mor_test".to_string(),
            Zeroizing::new(b"0123456789abcdef".to_vec()),
            b"wrapped:0123456789abcdef".to_vec(),
            col_deks,
            wrapped_col_deks,
        )
        .with_pkmt1_master_key_id("arn:aws:kms:us-east-1:123:key/mor")
        .get_writer_properties_builder()
        .build()
    } else {
        parquet::file::properties::WriterProperties::builder().build()
    };

    let mut writer = ArrowWriter::try_new(&mut buf, batch.schema(), Some(props)).unwrap();
    writer.write(batch).unwrap();
    writer.close().unwrap();
    buf
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mor_positional_puffin_and_encrypted_equality_deletes() {
    let table_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("email", DataType::Utf8, false, 2),
    ]));

    let data_uri = "s3://bucket/table/data/00000.parquet";

    // v2 Positional delete file deleting pos=0 for our file + pos=2 for another file (must ignore)
    let pos_schema = Arc::new(Schema::new(vec![
        field_with_id("file_path", DataType::Utf8, false, 2147483546),
        field_with_id("pos", DataType::Int64, false, 2147483545),
    ]));
    let pos_batch = RecordBatch::try_new(
        pos_schema,
        vec![
            Arc::new(StringArray::from(vec![
                data_uri,
                "s3://bucket/table/data/other.parquet",
            ])),
            Arc::new(Int64Array::from(vec![0, 2])),
        ],
    )
    .unwrap();
    let pos_bytes = Bytes::from(write_parquet_bytes(&pos_batch, None));

    // v3 Puffin deletion vector deleting pos=3
    let mut dv_map = RoaringTreemap::new();
    dv_map.insert(3);
    let puffin_bytes = Bytes::from(encode_puffin_file_with_dv(data_uri, &dv_map).unwrap());

    // Encrypted equality delete file deleting email == "bob@x.com" (field_id=2)
    let eq_schema = Arc::new(Schema::new(vec![field_with_id(
        "email",
        DataType::Utf8,
        false,
        2,
    )]));
    let eq_batch = RecordBatch::try_new(
        eq_schema,
        vec![Arc::new(StringArray::from(vec!["bob@x.com"]))],
    )
    .unwrap();
    let eq_bytes = Bytes::from(write_parquet_bytes(&eq_batch, Some("email")));

    let mut files = HashMap::new();
    files.insert("s3://bucket/table/del/pos.parquet".to_string(), pos_bytes);
    files.insert("s3://bucket/table/del/dv.puffin".to_string(), puffin_bytes);
    files.insert("s3://bucket/table/del/eq.parquet".to_string(), eq_bytes);
    let storage: Arc<dyn IngestionProvider> = Arc::new(MemoryStorage { files });

    let task = IcebergScanTask {
        data_file_path: data_uri.to_string(),
        file_size_in_bytes: None,
        delete_files: vec![
            IcebergDeleteFile {
                path: "s3://bucket/table/del/pos.parquet".to_string(),
                kind: DeleteFileKind::Positional,
                equality_field_ids: vec![],
                content_offset: None,
                content_size_in_bytes: None,
                referenced_data_file: None,
            },
            IcebergDeleteFile {
                path: "s3://bucket/table/del/dv.puffin".to_string(),
                kind: DeleteFileKind::DeletionVector,
                equality_field_ids: vec![],
                content_offset: None,
                content_size_in_bytes: None,
                referenced_data_file: None,
            },
            IcebergDeleteFile {
                path: "s3://bucket/table/del/eq.parquet".to_string(),
                kind: DeleteFileKind::Equality,
                equality_field_ids: vec![2],
                content_offset: None,
                content_size_in_bytes: None,
                referenced_data_file: None,
            },
        ],
        residual_filter: None,
        residual_predicates: Vec::new(),
    };

    // Authorized caller loads all deletes and filters rows 0 (pos), 1 (eq), 3 (DV) -> keeps rows 2 & 4
    let crypto_ok = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(ToggleKmsProvider {
            allow_decrypt: true,
        }),
    ));
    let mor_state = load_mor_delete_state(&task, &table_schema, &storage, &crypto_ok, Some("u1"))
        .await
        .unwrap();

    let data_batch = RecordBatch::try_new(
        table_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![100, 101, 102, 103, 104])),
            Arc::new(StringArray::from(vec![
                "alice@x.com",
                "bob@x.com",
                "carol@x.com",
                "dave@x.com",
                "erin@x.com",
            ])),
        ],
    )
    .unwrap();

    let filtered = filter_batch_mor_deletes(&data_batch, 0, &mor_state).unwrap();
    let kept_ids: Vec<i64> = filtered
        .column(0)
        .as_any()
        .downcast_ref::<Int64Array>()
        .unwrap()
        .values()
        .to_vec();
    assert_eq!(kept_ids, vec![102, 104]);

    // Unauthorized caller MUST fail closed on encrypted equality delete column
    let crypto_denied = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(ToggleKmsProvider {
            allow_decrypt: false,
        }),
    ));
    let err = load_mor_delete_state(&task, &table_schema, &storage, &crypto_denied, Some("u2"))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TableError::UnreadableEncryptedDeleteColumn(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mor_edge_cases_null_neg_zero_widening_and_invalid_tasks() {
    let data_uri = "s3://bucket/table/data/00001.parquet";
    let table_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("tag", DataType::Utf8, true, 2),
        field_with_id("score", DataType::Float64, true, 3),
    ]));

    // Equality deletes: Int32-widened id=20 (NULL tag, +0.0 score) AND id=30 ("del", NULL score)
    let eq_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int32, false, 1),
        field_with_id("tag", DataType::Utf8, true, 2),
        field_with_id("score", DataType::Float64, true, 3),
    ]));
    let eq_batch = RecordBatch::try_new(
        eq_schema,
        vec![
            Arc::new(Int32Array::from(vec![20, 30])),
            Arc::new(StringArray::from(vec![None, Some("del")])),
            Arc::new(Float64Array::from(vec![Some(0.0_f64), None])),
        ],
    )
    .unwrap();
    let eq_bytes = Bytes::from(write_parquet_bytes(&eq_batch, None));

    // Negative positional delete must fail closed
    let neg_pos_schema = Arc::new(Schema::new(vec![
        field_with_id("file_path", DataType::Utf8, false, 2147483546),
        field_with_id("pos", DataType::Int64, false, 2147483545),
    ]));
    let neg_pos_batch = RecordBatch::try_new(
        neg_pos_schema,
        vec![
            Arc::new(StringArray::from(vec![data_uri])),
            Arc::new(Int64Array::from(vec![-5])),
        ],
    )
    .unwrap();
    let neg_pos_bytes = Bytes::from(write_parquet_bytes(&neg_pos_batch, None));

    let mut files = HashMap::new();
    files.insert(
        "s3://bucket/table/del/eq_edge.parquet".to_string(),
        eq_bytes,
    );
    files.insert(
        "s3://bucket/table/del/neg_pos.parquet".to_string(),
        neg_pos_bytes,
    );
    let storage: Arc<dyn IngestionProvider> = Arc::new(MemoryStorage { files });
    let crypto_ok = Arc::new(CryptoManager::new(
        Arc::new(DekCache::default()),
        Arc::new(ToggleKmsProvider {
            allow_decrypt: true,
        }),
    ));

    // 1. Validate NULL == NULL and -0.0 == +0.0 and Int32->Int64 cast in filter_batch_mor_deletes
    let eq_task = IcebergScanTask {
        data_file_path: data_uri.to_string(),
        file_size_in_bytes: None,
        delete_files: vec![IcebergDeleteFile {
            path: "s3://bucket/table/del/eq_edge.parquet".to_string(),
            kind: DeleteFileKind::Equality,
            equality_field_ids: vec![1, 2, 3],
            content_offset: None,
            content_size_in_bytes: None,
            referenced_data_file: None,
        }],
        residual_filter: None,
        residual_predicates: Vec::new(),
    };
    let mor_state =
        load_mor_delete_state(&eq_task, &table_schema, &storage, &crypto_ok, Some("u1"))
            .await
            .unwrap();

    // Un-widened Int32 data batch tests dead-cast fix directly too
    let data_schema_i32 = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int32, false, 1),
        field_with_id("tag", DataType::Utf8, true, 2),
        field_with_id("score", DataType::Float64, true, 3),
    ]));
    let data_batch = RecordBatch::try_new(
        data_schema_i32,
        vec![
            Arc::new(Int32Array::from(vec![10, 20, 30, 40])),
            Arc::new(StringArray::from(vec![
                Some("keep"),
                None,
                Some("del"),
                Some("keep2"),
            ])),
            Arc::new(Float64Array::from(vec![
                Some(1.0),
                Some(-0.0_f64),
                None,
                Some(2.0),
            ])),
        ],
    )
    .unwrap();
    let filtered = filter_batch_mor_deletes(&data_batch, 0, &mor_state).unwrap();
    let kept: Vec<i32> = filtered
        .column(0)
        .as_any()
        .downcast_ref::<Int32Array>()
        .unwrap()
        .values()
        .to_vec();
    assert_eq!(kept, vec![10, 40]);

    // 2. referenced_data_file mismatch must fail closed
    let mismatch_task = IcebergScanTask {
        data_file_path: data_uri.to_string(),
        file_size_in_bytes: None,
        delete_files: vec![IcebergDeleteFile {
            path: "s3://bucket/table/del/dv.puffin".to_string(),
            kind: DeleteFileKind::DeletionVector,
            equality_field_ids: vec![],
            content_offset: Some(4),
            content_size_in_bytes: Some(12),
            referenced_data_file: Some("s3://bucket/table/data/other.parquet".to_string()),
        }],
        residual_filter: None,
        residual_predicates: Vec::new(),
    };
    let mismatch_err =
        load_mor_delete_state(&mismatch_task, &table_schema, &storage, &crypto_ok, None)
            .await
            .unwrap_err();
    assert!(matches!(mismatch_err, TableError::InvalidScanTask(_)));

    // 3. Zero-length DV slice must fail cleanly without underflow
    let zero_dv_task = IcebergScanTask {
        data_file_path: data_uri.to_string(),
        file_size_in_bytes: None,
        delete_files: vec![IcebergDeleteFile {
            path: "s3://bucket/table/del/dv.puffin".to_string(),
            kind: DeleteFileKind::DeletionVector,
            equality_field_ids: vec![],
            content_offset: Some(0),
            content_size_in_bytes: Some(0),
            referenced_data_file: None,
        }],
        residual_filter: None,
        residual_predicates: Vec::new(),
    };
    let zero_err = load_mor_delete_state(&zero_dv_task, &table_schema, &storage, &crypto_ok, None)
        .await
        .unwrap_err();
    assert!(matches!(zero_err, TableError::CorruptDeletionVector(_)));

    // 4. Negative pos offset must fail closed
    let neg_pos_task = IcebergScanTask {
        data_file_path: data_uri.to_string(),
        file_size_in_bytes: None,
        delete_files: vec![IcebergDeleteFile {
            path: "s3://bucket/table/del/neg_pos.parquet".to_string(),
            kind: DeleteFileKind::Positional,
            equality_field_ids: vec![],
            content_offset: None,
            content_size_in_bytes: None,
            referenced_data_file: None,
        }],
        residual_filter: None,
        residual_predicates: Vec::new(),
    };
    let neg_err = load_mor_delete_state(&neg_pos_task, &table_schema, &storage, &crypto_ok, None)
        .await
        .unwrap_err();
    assert!(matches!(neg_err, TableError::DeleteLoadFailed(_)));
}
