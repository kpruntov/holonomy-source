use arrow::array::{Array, Int64Array, RecordBatchReader, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use holonomy_core::crypto::pme_encrypt::PmeEncryptor;
use holonomy_core::table::field_mapping::{
    PARQUET_FIELD_ID_META_KEY, align_batch_to_table_schema, embed_parquet_field_ids,
    resolve_field_id_mapping,
};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use parquet::file::metadata::ParquetMetaDataReader;
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroizing;

fn field_with_id(name: &str, dt: DataType, nullable: bool, field_id: i32) -> Field {
    let mut meta = HashMap::new();
    meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), field_id.to_string());
    Field::new(name, dt, nullable).with_metadata(meta)
}

#[test]
fn test_resolve_renamed_evolved_and_colliding_columns() {
    // Historical Parquet file: (id=1 -> id, cust_email=2 -> email, legacy_note=99)
    let file_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("cust_email", DataType::Utf8, false, 2),
        field_with_id("legacy_note", DataType::Utf8, true, 99),
    ]));

    let batch = RecordBatch::try_new(
        file_schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![10, 20])),
            Arc::new(StringArray::from(vec!["a@x.com", "b@x.com"])),
            Arc::new(StringArray::from(vec![Some("old1"), Some("old2")])),
        ],
    )
    .unwrap();

    // Encrypt `cust_email` to verify physical encryption follows the renamed logical column
    let mut column_deks = HashMap::new();
    column_deks.insert(
        "cust_email".to_string(),
        Zeroizing::new(b"fedcba9876543210".to_vec()),
    );
    let mut wrapped_column_deks = HashMap::new();
    wrapped_column_deks.insert("cust_email".to_string(), b"wrapped_email".to_vec());
    let encryptor = PmeEncryptor::new(
        "test_rename".to_string(),
        Zeroizing::new(b"0123456789abcdef".to_vec()),
        b"wrapped_footer".to_vec(),
        column_deks,
        wrapped_column_deks,
    );

    let mut buf = Vec::new();
    let props = encryptor.get_writer_properties_builder().build();
    {
        let mut writer = ArrowWriter::try_new(&mut buf, file_schema.clone(), Some(props)).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    let parquet_bytes = Bytes::from(buf);
    let parquet_meta = ParquetMetaDataReader::new()
        .parse_and_finish(&parquet_bytes)
        .unwrap();

    // Verify field IDs actually persisted into Parquet Thrift schema elements
    let root_fields = parquet_meta
        .file_metadata()
        .schema_descr()
        .root_schema()
        .get_fields();
    assert!(root_fields[1].get_basic_info().has_id());
    assert_eq!(root_fields[1].get_basic_info().id(), 2);

    // Evolved table schema:
    // - `cust_email` renamed to `email` (same field_id=2)
    // - `country` added as new column (field_id=3, absent in file)
    // - `legacy_note` dropped and replaced with a new column reusing name `legacy_note` (field_id=100 != 99)
    let table_schema = Arc::new(Schema::new(vec![
        field_with_id("id", DataType::Int64, false, 1),
        field_with_id("email", DataType::Utf8, false, 2),
        field_with_id("country", DataType::Utf8, true, 3),
        field_with_id("legacy_note", DataType::Utf8, true, 100),
    ]));

    let decryption_props = parquet::encryption::decrypt::FileDecryptionProperties::builder(
        b"0123456789abcdef".to_vec(),
    )
    .with_column_key("cust_email", b"fedcba9876543210".to_vec())
    .build()
    .unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new_with_options(
        parquet_bytes,
        ArrowReaderOptions::new().with_file_decryption_properties(decryption_props),
    )
    .unwrap()
    .build()
    .unwrap();
    let file_arrow_schema = reader.schema();
    let raw_batches: Vec<RecordBatch> = reader.collect::<Result<Vec<_>, _>>().unwrap();

    let mapping = resolve_field_id_mapping(&table_schema, &parquet_meta, &file_arrow_schema);

    let email_entry = mapping.entry_by_target_name("email").unwrap();
    assert_eq!(
        email_entry.physical_column_name.as_deref(),
        Some("cust_email")
    );
    assert!(email_entry.is_physically_encrypted);

    let country_entry = mapping.entry_by_target_name("country").unwrap();
    assert_eq!(country_entry.physical_column_index, None);
    assert!(!country_entry.is_physically_encrypted);

    // Dropped-and-readded column sharing same old name MUST NOT resolve to field_id=99
    let note_entry = mapping.entry_by_target_name("legacy_note").unwrap();
    assert_eq!(note_entry.physical_column_index, None);

    let aligned = align_batch_to_table_schema(&raw_batches[0], &table_schema, &mapping).unwrap();
    assert_eq!(aligned.num_rows(), 2);
    assert_eq!(aligned.schema().field(1).name(), "email");
    assert_eq!(
        aligned
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .value(0),
        "a@x.com"
    );
    assert_eq!(aligned.column(2).null_count(), 2);
    assert_eq!(aligned.column(3).null_count(), 2);
}

#[test]
fn test_embed_parquet_field_ids_fails_closed_when_unmapped() {
    let schema = Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, false),
    ]);
    let mut partial = HashMap::new();
    partial.insert("id".to_string(), 1);
    assert!(embed_parquet_field_ids(&schema, &partial).is_err());

    partial.insert("email".to_string(), 2);
    let embedded = embed_parquet_field_ids(&schema, &partial).unwrap();
    assert_eq!(
        embedded
            .field(1)
            .metadata()
            .get(PARQUET_FIELD_ID_META_KEY)
            .map(String::as_str),
        Some("2")
    );

    // Reject nested/complex types until recursive field_id embedding is supported
    let nested_schema = Schema::new(vec![Field::new(
        "profile",
        DataType::Struct(vec![Field::new("name", DataType::Utf8, true)].into()),
        true,
    )]);
    let mut nested_map = HashMap::new();
    nested_map.insert("profile".to_string(), 10);
    assert!(matches!(
        embed_parquet_field_ids(&nested_schema, &nested_map),
        Err(holonomy_core::table::TableError::SchemaAlignmentFailed(_))
    ));
}
