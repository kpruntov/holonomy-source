pub mod field_mapping;
pub mod mor_deletes;
pub mod puffin_dv;
pub mod scan_task;

use thiserror::Error;

/// Errors raised by Iceberg table scan mapping, Merge-on-Read delete handling,
/// Puffin deletion vector decoding, and schema-ID alignment.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum TableError {
    #[error("Missing Parquet field_id mapping for column '{0}'")]
    MissingFieldId(String),
    #[error("Corrupt Puffin deletion vector: {0}")]
    CorruptDeletionVector(String),
    #[error("Unsupported Puffin feature: {0}")]
    UnsupportedPuffinFeature(String),
    #[error("Failed to load Merge-on-Read delete file: {0}")]
    DeleteLoadFailed(String),
    #[error("Fail-closed: unreadable equality delete column '{0}'")]
    UnreadableEncryptedDeleteColumn(String),
    #[error("Schema alignment failed: {0}")]
    SchemaAlignmentFailed(String),
    #[error("Invalid Iceberg scan task: {0}")]
    InvalidScanTask(String),
}
