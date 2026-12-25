// @trace TASK-118
use arrow::array::Int32Array;
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use bytes::Bytes;
use holonomy_core::crypto::pme_encrypt::{StorageUploader, StreamItem};
use holonomy_core::manager::channel_writer::{ChannelWriter, STREAMING_CHUNK_SIZE};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct RecordingUploader {
    bytes: Arc<Mutex<Vec<u8>>>,
    saw_success: Arc<Mutex<bool>>,
}

#[async_trait::async_trait]
impl StorageUploader for RecordingUploader {
    async fn upload_stream(
        &self,
        _key: &str,
        mut rx: tokio::sync::mpsc::Receiver<StreamItem>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        while let Some(item) = rx.recv().await {
            match item {
                StreamItem::Data(chunk) => {
                    self.bytes.lock().unwrap().extend_from_slice(&chunk);
                }
                StreamItem::Success => {
                    *self.saw_success.lock().unwrap() = true;
                    break;
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn test_channel_writer_serializes_multiple_batches() {
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int32, false)]));
    let batch1 = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int32Array::from(vec![1, 2, 3]))],
    )
    .unwrap();
    let batch2 = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(Int32Array::from(vec![4, 5, 6]))],
    )
    .unwrap();

    let uploader = Arc::new(RecordingUploader::default());
    let mut channel_writer = ChannelWriter::spawn_streaming(
        schema.clone(),
        None,
        uploader.clone(),
        "test.parquet".to_string(),
        STREAMING_CHUNK_SIZE,
    );

    channel_writer
        .send(batch1)
        .await
        .expect("Failed to send batch 1");
    channel_writer
        .send(batch2)
        .await
        .expect("Failed to send batch 2");

    let total_bytes = channel_writer
        .finish()
        .await
        .expect("Failed to finish streaming writer");

    assert!(total_bytes > 0);
    assert!(*uploader.saw_success.lock().unwrap());

    let serialized_bytes = uploader.bytes.lock().unwrap().clone();
    assert_eq!(serialized_bytes.len() as u64, total_bytes);

    let mut reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(serialized_bytes))
        .unwrap()
        .build()
        .unwrap();

    let read_batch1 = reader.next().unwrap().unwrap();
    assert_eq!(read_batch1.num_rows(), 6);
}
