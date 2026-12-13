use crate::crypto::pkmt1::KeyMaterialFormat;
use crate::ingestion::s3_client::{Predicate, VendedStorageCredentials};
use arrow::datatypes::SchemaRef;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Kind of Iceberg Merge-on-Read delete artifact attached to a scan task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteFileKind {
    Positional,
    Equality,
    DeletionVector,
}

/// Metadata describing a single delete file or Puffin deletion vector slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcebergDeleteFile {
    pub path: String,
    pub kind: DeleteFileKind,
    #[serde(default)]
    pub equality_field_ids: Vec<i32>,
    #[serde(default)]
    pub content_offset: Option<u64>,
    #[serde(default)]
    pub content_size_in_bytes: Option<u64>,
    #[serde(default)]
    pub referenced_data_file: Option<String>,
}

/// Catalog-planned data file task together with associated MoR delete files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IcebergScanTask {
    pub data_file_path: String,
    #[serde(default)]
    pub file_size_in_bytes: Option<u64>,
    #[serde(default)]
    pub delete_files: Vec<IcebergDeleteFile>,
    #[serde(default)]
    pub residual_filter: Option<String>,
    #[serde(default)]
    pub residual_predicates: Vec<Predicate>,
}

/// Complete catalog-planned scan request executed by `ScanOrchestrator::scan_iceberg_table`.
#[derive(Debug, Clone)]
pub struct IcebergScanPlan {
    pub table_identifier: String,
    pub table_location: String,
    pub table_schema: SchemaRef,
    pub tasks: Vec<IcebergScanTask>,
    pub vended_credentials: Option<VendedStorageCredentials>,
    pub projected_columns: Option<Vec<String>>,
    pub predicates: Vec<Predicate>,
    pub caller_filter_columns: Vec<String>,
}

/// Request parameters for writing a validated encrypted Parquet data file for an Iceberg table.
#[derive(Debug, Clone)]
pub struct IcebergTableWriteRequest {
    pub table_identifier: String,
    pub table_location: String,
    pub target_file_uri: String,
    pub field_id_map: HashMap<String, i32>,
    pub key_material_format: KeyMaterialFormat,
    pub master_key_id: Option<String>,
    pub vended_credentials: Option<VendedStorageCredentials>,
}

/// Metadata returned to the Iceberg gateway so an atomic snapshot commit can register the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrittenTableDataFile {
    pub file_uri: String,
    pub record_count: u64,
    pub file_size_in_bytes: u64,
    pub encrypted_columns: Vec<String>,
}
