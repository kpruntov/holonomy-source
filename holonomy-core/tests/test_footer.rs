// @trace TASK-044
use holonomy_core::schema::footer::fetch_parquet_metadata;
use mockito::Server;

#[tokio::test]
async fn test_fetch_metadata_range_requests() {
    let mut server = Server::new_async().await;
    let url = server.url();

    let mock_8bytes = server
        .mock("GET", "/")
        .match_header("Range", "bytes=-8")
        .with_status(206)
        .with_body(vec![16, 0, 0, 0, b'P', b'A', b'R', b'1'])
        .create_async()
        .await;

    let mock_24bytes = server
        .mock("GET", "/")
        .match_header("Range", "bytes=-24")
        .with_status(206)
        .with_body(vec![0; 24]) // dummy body
        .create_async()
        .await;

    let client = reqwest::Client::new();
    let res = fetch_parquet_metadata(None, Some(&client), &url).await;

    assert!(res.is_err());

    mock_8bytes.assert_async().await;
    mock_24bytes.assert_async().await;
}

#[tokio::test]
async fn test_fetch_metadata_invalid_magic() {
    let mut server = Server::new_async().await;
    let url = server.url();

    let mock_8bytes = server
        .mock("GET", "/")
        .match_header("Range", "bytes=-8")
        .with_status(206)
        .with_body(vec![16, 0, 0, 0, b'I', b'N', b'V', b'L'])
        .create_async()
        .await;

    let client = reqwest::Client::new();
    let res = fetch_parquet_metadata(None, Some(&client), &url).await;

    assert!(res.is_err());
    assert!(
        res.unwrap_err()
            .to_string()
            .contains("Invalid magic number")
    );

    mock_8bytes.assert_async().await;
}

#[tokio::test]
async fn test_fetch_metadata_real_parquet_footer_via_range_requests() {
    use arrow::array::{Int32Array, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};
    use arrow::record_batch::RecordBatch;
    use parquet::arrow::{ArrowWriter, parquet_to_arrow_schema};
    use std::sync::Arc;

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("email", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int32Array::from(vec![1, 2])),
            Arc::new(StringArray::from(vec!["a@example.com", "b@example.com"])),
        ],
    )
    .unwrap();

    let mut parquet_bytes = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut parquet_bytes, schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    let total_len = parquet_bytes.len();
    let suffix_start = total_len - 8;
    let footer_len = u32::from_le_bytes(
        parquet_bytes[suffix_start..suffix_start + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let metadata_start = total_len - 8 - footer_len;
    let fetch_len = footer_len + 8;

    let mut server = mockito::Server::new_async().await;
    let url = format!("{}/remote_users.parquet", server.url());

    let mock_tail = server
        .mock("GET", "/remote_users.parquet")
        .match_header("Range", "bytes=-8")
        .with_status(206)
        .with_body(&parquet_bytes[suffix_start..])
        .expect(1)
        .create_async()
        .await;

    let expected_meta_range = format!("bytes=-{}", fetch_len);
    let mock_footer = server
        .mock("GET", "/remote_users.parquet")
        .match_header("Range", expected_meta_range.as_str())
        .with_status(206)
        .with_body(&parquet_bytes[metadata_start..])
        .expect(1)
        .create_async()
        .await;

    let client = reqwest::Client::new();
    let metadata = fetch_parquet_metadata(None, Some(&client), &url)
        .await
        .expect("Failed to fetch remote Parquet metadata via range requests");

    mock_tail.assert_async().await;
    mock_footer.assert_async().await;

    let file_meta = metadata.file_metadata();
    assert_eq!(file_meta.num_rows(), 2);

    let cols = file_meta.schema_descr().columns();
    assert_eq!(cols.len(), 2);
    assert_eq!(cols[0].name(), "id");
    assert_eq!(cols[1].name(), "email");

    let arrow_schema = parquet_to_arrow_schema(
        file_meta.schema_descr(),
        file_meta.key_value_metadata(),
    )
    .expect("Failed to convert Parquet schema to Arrow schema");
    assert_eq!(arrow_schema.field(0).data_type(), &DataType::Int32);
    assert_eq!(arrow_schema.field(1).data_type(), &DataType::Utf8);
}
