// @trace TASK-118
use crate::crypto::pme_encrypt::{StorageUploader, StreamItem};
use arrow::datatypes::SchemaRef;
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::errors::ParquetError;
use parquet::file::properties::WriterProperties;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Exact uniform multipart chunk size (8 MiB, >= 5 MiB minimum for S3/R2).
pub const STREAMING_CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// Default streaming row group row count (131,072 rows) for bounded host memory.
pub const STREAMING_ROW_GROUP_ROWS: usize = 131_072;

/// `std::io::Write` sink that emits exact `chunk_size` chunks downstream and flushes the
/// final tail chunk only on drop after `ArrowWriter::close()` completes without abort.
pub(crate) struct ChunkedStreamSink {
    buffer: Vec<u8>,
    chunk_size: usize,
    tx: mpsc::Sender<StreamItem>,
    has_failed: bool,
    aborted: Arc<AtomicBool>,
    tail_send_failed: Arc<AtomicBool>,
    bytes_written: Arc<AtomicU64>,
}

impl ChunkedStreamSink {
    pub(crate) fn new(
        chunk_size: usize,
        tx: mpsc::Sender<StreamItem>,
        aborted: Arc<AtomicBool>,
        tail_send_failed: Arc<AtomicBool>,
        bytes_written: Arc<AtomicU64>,
    ) -> Self {
        assert!(chunk_size > 0, "ChunkedStreamSink chunk_size must be > 0");
        Self {
            buffer: Vec::with_capacity(chunk_size),
            chunk_size,
            tx,
            has_failed: false,
            aborted,
            tail_send_failed,
            bytes_written,
        }
    }

    fn flush_final(&mut self) {
        let externally_aborted = self.aborted.load(Ordering::Acquire);
        if !self.buffer.is_empty() && !self.has_failed && !externally_aborted {
            let chunk = std::mem::take(&mut self.buffer);
            if self.tx.blocking_send(StreamItem::Data(chunk)).is_err() {
                self.tail_send_failed.store(true, Ordering::Release);
                self.has_failed = true;
            }
        }
    }
}

impl std::io::Write for ChunkedStreamSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        while self.buffer.len() >= self.chunk_size {
            let remaining = self.buffer.split_off(self.chunk_size);
            let chunk = std::mem::replace(&mut self.buffer, remaining);
            if self.tx.blocking_send(StreamItem::Data(chunk)).is_err() {
                self.has_failed = true;
                return Err(std::io::Error::other("Upload channel closed"));
            }
        }
        self.bytes_written
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Defer partial chunk flushing until drop after `ArrowWriter::close()`,
        // preventing undersized (< 5 MiB) non-final multipart S3/R2 uploads.
        Ok(())
    }
}

impl Drop for ChunkedStreamSink {
    fn drop(&mut self) {
        self.flush_final();
    }
}

/// Bounded-memory streaming Parquet writer piping Arrow `RecordBatch`es through `ArrowWriter`
/// into a `StorageUploader` in exact uniform chunks (`STREAMING_CHUNK_SIZE`).
pub struct ChannelWriter {
    tx: Option<mpsc::Sender<RecordBatch>>,
    aborted: Arc<AtomicBool>,
    serialize_task: Option<JoinHandle<Result<u64, ParquetError>>>,
    upload_task: Option<JoinHandle<Result<(), String>>>,
}

impl ChannelWriter {
    /// Spawns background serialization and upload tasks connected by bounded channels.
    pub fn spawn_streaming(
        schema: SchemaRef,
        pme_props: Option<WriterProperties>,
        uploader: Arc<dyn StorageUploader>,
        target_key: String,
        chunk_size: usize,
    ) -> Self {
        assert!(chunk_size > 0, "ChannelWriter chunk_size must be > 0");
        let (batch_tx, mut batch_rx) = mpsc::channel::<RecordBatch>(4);
        let (stream_tx, stream_rx) = mpsc::channel::<StreamItem>(4);
        let aborted = Arc::new(AtomicBool::new(false));
        let aborted_bg = aborted.clone();
        let tail_send_failed = Arc::new(AtomicBool::new(false));
        let tail_send_failed_bg = tail_send_failed.clone();
        let bytes_written = Arc::new(AtomicU64::new(0));
        let bytes_written_bg = bytes_written.clone();

        let upload_task = tokio::spawn(async move {
            uploader
                .upload_stream(&target_key, stream_rx)
                .await
                .map_err(|e| format!("{:?}", e))
        });

        let serialize_task = tokio::task::spawn_blocking(move || {
            let sink = ChunkedStreamSink::new(
                chunk_size,
                stream_tx.clone(),
                aborted_bg.clone(),
                tail_send_failed_bg.clone(),
                bytes_written_bg.clone(),
            );
            let mut writer = match ArrowWriter::try_new(sink, schema, pme_props) {
                Ok(w) => w,
                Err(e) => {
                    aborted_bg.store(true, Ordering::Release);
                    return Err(e);
                }
            };

            while let Some(batch) = batch_rx.blocking_recv() {
                if aborted_bg.load(Ordering::Acquire) {
                    return Err(ParquetError::General("Writer aborted".to_string()));
                }
                if let Err(e) = writer.write(&batch) {
                    aborted_bg.store(true, Ordering::Release);
                    return Err(e);
                }
            }

            if aborted_bg.load(Ordering::Acquire) {
                return Err(ParquetError::General("Writer aborted".to_string()));
            }

            // Close Parquet writer so footer is emitted and `ChunkedStreamSink::drop` flushes the
            // final tail chunk before we signal `StreamItem::Success`.
            if let Err(e) = writer.close() {
                aborted_bg.store(true, Ordering::Release);
                return Err(e);
            }

            if tail_send_failed_bg.load(Ordering::Acquire) {
                return Err(ParquetError::General(
                    "Upload stream closed while flushing tail chunk".to_string(),
                ));
            }

            if stream_tx.blocking_send(StreamItem::Success).is_err() {
                return Err(ParquetError::General(
                    "Upload channel closed before StreamItem::Success".to_string(),
                ));
            }

            Ok(bytes_written_bg.load(Ordering::Relaxed))
        });

        Self {
            tx: Some(batch_tx),
            aborted,
            serialize_task: Some(serialize_task),
            upload_task: Some(upload_task),
        }
    }

    /// Sends a `RecordBatch` to the background serializer with bounded backpressure.
    pub async fn send(&mut self, batch: RecordBatch) -> Result<(), String> {
        if self.aborted.load(Ordering::Acquire) {
            return Err("Writer has been aborted".to_string());
        }
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| "Writer channel is already closed".to_string())?;
        tx.send(batch)
            .await
            .map_err(|_| "Background writer channel closed unexpectedly".to_string())
    }

    /// Closes the batch channel and awaits both serialization and upload completion.
    pub async fn finish(mut self) -> Result<u64, String> {
        drop(self.tx.take());
        let serialize_task = self.serialize_task.take();
        let upload_task = self.upload_task.take();

        let (ser_res, up_res) = match (serialize_task, upload_task) {
            (Some(s), Some(u)) => tokio::join!(s, u),
            _ => return Err("Writer tasks already consumed".to_string()),
        };

        // Prefer surfacing upload failures before secondary "upload channel closed" serializer errors.
        up_res
            .map_err(|e| format!("Upload task panicked: {}", e))?
            .map_err(|e| format!("Upload failed: {}", e))?;
        let bytes = ser_res
            .map_err(|e| format!("Serialization task panicked: {}", e))?
            .map_err(|e| format!("Parquet serialization failed: {}", e))?;
        Ok(bytes)
    }

    /// Marks aborted, closes the batch channel, and deterministically awaits both background tasks
    /// so multipart upload abort or local temporary file cleanup finishes before returning.
    pub async fn abort_and_join(mut self) {
        self.aborted.store(true, Ordering::Release);
        drop(self.tx.take());
        let serialize_task = self.serialize_task.take();
        let upload_task = self.upload_task.take();
        match (serialize_task, upload_task) {
            (Some(s), Some(u)) => {
                let _ = tokio::join!(s, u);
            }
            (Some(s), None) => {
                let _ = s.await;
            }
            (None, Some(u)) => {
                let _ = u.await;
            }
            (None, None) => {}
        }
    }
}

impl Drop for ChannelWriter {
    fn drop(&mut self) {
        if self.tx.is_some() || self.serialize_task.is_some() || self.upload_task.is_some() {
            self.aborted.store(true, Ordering::Release);
            drop(self.tx.take());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_chunked_stream_sink_defers_partial_flush_until_drop() {
        let (tx, mut rx) = mpsc::channel(4);
        let aborted = Arc::new(AtomicBool::new(false));
        let tail_failed = Arc::new(AtomicBool::new(false));
        let bytes = Arc::new(AtomicU64::new(0));
        {
            let mut sink = ChunkedStreamSink::new(1024, tx, aborted, tail_failed, bytes);
            sink.write_all(&[7u8; 512]).unwrap();
            sink.flush().unwrap();
            assert!(
                rx.try_recv().is_err(),
                "flush() must never emit an undersized (< chunk_size) non-final chunk"
            );
        }
        match rx.try_recv().expect("expected final tail chunk on drop") {
            StreamItem::Data(chunk) => assert_eq!(chunk.len(), 512),
            StreamItem::Success => panic!("unexpected Success"),
        }
    }
}
