use crate::ingestion::s3_client::IngestionProvider;
use crate::manager::crypto_manager::CryptoManager;
use crate::table::TableError;
use crate::table::field_mapping::extract_arrow_field_id;
use crate::table::puffin_dv::{parse_deletion_vector_blob, parse_puffin_file_dvs};
use crate::table::scan_task::{DeleteFileKind, IcebergScanTask};
use arrow::array::{
    Array, ArrayRef, BooleanArray, Float32Array, Float64Array, Int64Array, LargeStringArray,
    StringArray, StringViewArray,
};
use arrow::datatypes::{DataType, Schema};
use arrow::record_batch::RecordBatch;
use arrow::row::{RowConverter, SortField};
use bytes::Bytes;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder};
use roaring::RoaringTreemap;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const POSITIONAL_DELETE_FILE_PATH_FIELD_ID: i32 = 2147483546;
const POSITIONAL_DELETE_POS_FIELD_ID: i32 = 2147483545;

/// Encoded equality-delete tuple keys aligned to target Iceberg table columns.
#[derive(Debug, Clone)]
pub struct EqualityDeleteSet {
    pub equality_field_ids: Vec<i32>,
    pub target_column_names: Vec<String>,
    pub target_types: Vec<DataType>,
    pub sort_fields: Vec<SortField>,
    pub deleted_rows: HashSet<Vec<u8>>,
}

/// Combined Merge-on-Read delete state for a single Iceberg data file scan task.
#[derive(Debug, Clone, Default)]
pub struct MorDeleteState {
    pub deleted_positions: RoaringTreemap,
    pub equality_sets: Vec<EqualityDeleteSet>,
}

impl MorDeleteState {
    pub fn is_empty(&self) -> bool {
        self.deleted_positions.is_empty() && self.equality_sets.is_empty()
    }

    /// Returns unique logical table column names needed to evaluate equality deletes.
    pub fn required_equality_column_names(&self) -> Vec<String> {
        let mut cols = Vec::new();
        for eq_set in &self.equality_sets {
            for col in &eq_set.target_column_names {
                if !cols.contains(col) {
                    cols.push(col.clone());
                }
            }
        }
        cols
    }

    pub fn required_equality_field_ids(&self) -> HashSet<i32> {
        self.equality_sets
            .iter()
            .flat_map(|eq| eq.equality_field_ids.iter().copied())
            .collect()
    }
}

/// Loads all positional delete files, Puffin deletion vectors, and equality delete files
/// associated with `task`. Fails closed if encrypted delete columns cannot be decrypted.
pub async fn load_mor_delete_state(
    task: &IcebergScanTask,
    table_schema: &Schema,
    storage: &Arc<dyn IngestionProvider>,
    crypto_manager: &Arc<CryptoManager>,
    user_hash: Option<&str>,
) -> Result<MorDeleteState, TableError> {
    let mut state = MorDeleteState::default();
    if task.delete_files.is_empty() {
        return Ok(state);
    }

    let is_none_kms = crypto_manager.is_none_kms();
    let decryption_props = if is_none_kms {
        None
    } else {
        Some(
            crypto_manager
                .get_decryption_properties(None, user_hash.map(str::to_string))
                .map_err(|e| TableError::UnreadableEncryptedDeleteColumn(e.to_string()))?,
        )
    };

    for delete_file in &task.delete_files {
        if let Some(ref ref_file) = delete_file.referenced_data_file
            && ref_file != &task.data_file_path
        {
            return Err(TableError::InvalidScanTask(format!(
                "Delete file '{}' is bound to '{}', expected '{}'",
                delete_file.path, ref_file, task.data_file_path
            )));
        }

        match delete_file.kind {
            DeleteFileKind::DeletionVector => {
                if let (Some(offset), Some(size)) = (
                    delete_file.content_offset,
                    delete_file.content_size_in_bytes,
                ) {
                    if size == 0 {
                        return Err(TableError::CorruptDeletionVector(
                            "Zero-length deletion vector slice".to_string(),
                        ));
                    }
                    let end = offset.checked_add(size).ok_or_else(|| {
                        TableError::CorruptDeletionVector("DV byte range overflow".to_string())
                    })?;
                    let bytes = storage
                        .fetch_byte_range(&delete_file.path, offset as usize..end as usize)
                        .await
                        .map_err(|e| {
                            TableError::DeleteLoadFailed(format!(
                                "Failed fetching DV slice '{}': {:?}",
                                delete_file.path, e
                            ))
                        })?;
                    let dv_map = parse_deletion_vector_blob(&bytes)?;
                    state.deleted_positions |= dv_map;
                } else {
                    let bytes =
                        storage
                            .fetch_entire_file(&delete_file.path)
                            .await
                            .map_err(|e| {
                                TableError::DeleteLoadFailed(format!(
                                    "Failed fetching Puffin DV '{}': {:?}",
                                    delete_file.path, e
                                ))
                            })?;
                    let dv_map = parse_puffin_file_dvs(&bytes, Some(&task.data_file_path))?;
                    state.deleted_positions |= dv_map;
                }
            }
            DeleteFileKind::Positional => {
                let bytes = storage
                    .fetch_entire_file(&delete_file.path)
                    .await
                    .map_err(|e| {
                        TableError::DeleteLoadFailed(format!(
                            "Failed fetching positional delete file '{}': {:?}",
                            delete_file.path, e
                        ))
                    })?;
                let target_ref = task.data_file_path.clone();
                let dec_props = decryption_props.clone();
                let positions = tokio::task::spawn_blocking(move || {
                    parse_positional_delete_parquet(bytes, &target_ref, dec_props, is_none_kms)
                })
                .await
                .map_err(|e| {
                    TableError::DeleteLoadFailed(format!("Positional delete task failed: {}", e))
                })??;
                state.deleted_positions |= positions;
            }
            DeleteFileKind::Equality => {
                if delete_file.equality_field_ids.is_empty() {
                    return Err(TableError::InvalidScanTask(format!(
                        "Equality delete file '{}' has empty equality_field_ids",
                        delete_file.path
                    )));
                }
                let bytes = storage
                    .fetch_entire_file(&delete_file.path)
                    .await
                    .map_err(|e| {
                        TableError::DeleteLoadFailed(format!(
                            "Failed fetching equality delete file '{}': {:?}",
                            delete_file.path, e
                        ))
                    })?;
                let eq_field_ids = delete_file.equality_field_ids.clone();
                let schema_owned = table_schema.clone();
                let dec_props = decryption_props.clone();
                let eq_set = tokio::task::spawn_blocking(move || {
                    parse_equality_delete_parquet(
                        bytes,
                        &eq_field_ids,
                        &schema_owned,
                        dec_props,
                        is_none_kms,
                    )
                })
                .await
                .map_err(|e| {
                    TableError::UnreadableEncryptedDeleteColumn(format!(
                        "Equality delete task failed: {}",
                        e
                    ))
                })??;
                state.equality_sets.push(eq_set);
            }
        }
    }

    Ok(state)
}

fn find_parquet_column_index(
    builder: &ParquetRecordBatchReaderBuilder<Bytes>,
    target_field_id: Option<i32>,
    fallback_name: &str,
) -> Option<usize> {
    let root_fields = builder
        .metadata()
        .file_metadata()
        .schema_descr()
        .root_schema()
        .get_fields();
    let mut parquet_name_to_id = HashMap::new();
    let mut has_any_id = false;
    for root_field in root_fields {
        let basic = root_field.get_basic_info();
        if basic.has_id() {
            has_any_id = true;
            parquet_name_to_id.insert(basic.name().to_string(), basic.id());
        }
    }

    if let Some(target_fid) = target_field_id
        && (has_any_id
            || builder
                .schema()
                .fields()
                .iter()
                .any(|f| extract_arrow_field_id(f).is_some()))
    {
        return builder.schema().fields().iter().position(|f| {
            let fid = parquet_name_to_id
                .get(f.name())
                .copied()
                .or_else(|| extract_arrow_field_id(f));
            fid == Some(target_fid)
        });
    }

    builder
        .schema()
        .fields()
        .iter()
        .position(|f| f.name() == fallback_name)
}

fn parse_positional_delete_parquet(
    bytes: Bytes,
    target_data_file_path: &str,
    decryption_props: Option<Arc<parquet::encryption::decrypt::FileDecryptionProperties>>,
    is_none_kms: bool,
) -> Result<RoaringTreemap, TableError> {
    let mut options = ArrowReaderOptions::new();
    if let Some(props) = decryption_props {
        options = options.with_file_decryption_properties(props);
    }
    let builder =
        ParquetRecordBatchReaderBuilder::try_new_with_options(bytes, options).map_err(|e| {
            TableError::DeleteLoadFailed(format!("Invalid positional delete Parquet: {}", e))
        })?;
    if is_none_kms && crate::manager::parquet_file_has_any_encryption(builder.metadata()) {
        return Err(TableError::UnreadableEncryptedDeleteColumn(
            "KMS is disabled (kms.provider = 'none') and cannot read an encrypted Iceberg positional delete file."
                .to_string(),
        ));
    }

    let file_path_idx = find_parquet_column_index(
        &builder,
        Some(POSITIONAL_DELETE_FILE_PATH_FIELD_ID),
        "file_path",
    )
    .ok_or_else(|| {
        TableError::DeleteLoadFailed(
            "Positional delete file missing 'file_path' column".to_string(),
        )
    })?;
    let pos_idx = find_parquet_column_index(&builder, Some(POSITIONAL_DELETE_POS_FIELD_ID), "pos")
        .ok_or_else(|| {
            TableError::DeleteLoadFailed("Positional delete file missing 'pos' column".to_string())
        })?;

    let file_path_name = builder.schema().field(file_path_idx).name().clone();
    let pos_name = builder.schema().field(pos_idx).name().clone();

    let mut leaf_indices = Vec::new();
    for (leaf_idx, col_descr) in builder.parquet_schema().columns().iter().enumerate() {
        let top = col_descr.path().parts().first().map(String::as_str);
        if top == Some(file_path_name.as_str()) || top == Some(pos_name.as_str()) {
            leaf_indices.push(leaf_idx);
        }
    }
    let mask = ProjectionMask::leaves(builder.parquet_schema(), leaf_indices);
    let reader = builder.with_projection(mask).build().map_err(|e| {
        TableError::DeleteLoadFailed(format!("Positional delete read failed: {}", e))
    })?;

    let mut positions = RoaringTreemap::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|e| {
            TableError::DeleteLoadFailed(format!("Positional delete batch failed: {}", e))
        })?;
        let path_col = batch.column_by_name(&file_path_name).ok_or_else(|| {
            TableError::DeleteLoadFailed("Missing projected 'file_path' column".to_string())
        })?;
        let pos_col = batch.column_by_name(&pos_name).ok_or_else(|| {
            TableError::DeleteLoadFailed("Missing projected 'pos' column".to_string())
        })?;
        let pos_arr = pos_col
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or_else(|| {
                TableError::DeleteLoadFailed("Positional delete 'pos' must be Int64".to_string())
            })?;

        for row_idx in 0..batch.num_rows() {
            if path_col.is_null(row_idx) || pos_arr.is_null(row_idx) {
                continue;
            }
            let row_file_path = string_value_at(path_col.as_ref(), row_idx)?;
            if crate::ingestion::local_file_provider::data_file_paths_match(
                row_file_path,
                target_data_file_path,
            ) {
                let pos_val = pos_arr.value(row_idx);
                if pos_val < 0 {
                    return Err(TableError::DeleteLoadFailed(format!(
                        "Negative positional delete row offset {} for '{}'",
                        pos_val, target_data_file_path
                    )));
                }
                positions.insert(pos_val as u64);
            }
        }
    }

    Ok(positions)
}

fn string_value_at(arr: &dyn Array, row_idx: usize) -> Result<&str, TableError> {
    if let Some(s) = arr.as_any().downcast_ref::<StringArray>() {
        return Ok(s.value(row_idx));
    }
    if let Some(s) = arr.as_any().downcast_ref::<LargeStringArray>() {
        return Ok(s.value(row_idx));
    }
    if let Some(s) = arr.as_any().downcast_ref::<StringViewArray>() {
        return Ok(s.value(row_idx));
    }
    Err(TableError::DeleteLoadFailed(format!(
        "Expected UTF-8 string column for 'file_path', got {:?}",
        arr.data_type()
    )))
}

fn parse_equality_delete_parquet(
    bytes: Bytes,
    equality_field_ids: &[i32],
    table_schema: &Schema,
    decryption_props: Option<Arc<parquet::encryption::decrypt::FileDecryptionProperties>>,
    is_none_kms: bool,
) -> Result<EqualityDeleteSet, TableError> {
    let mut target_column_names = Vec::with_capacity(equality_field_ids.len());
    let mut target_types = Vec::with_capacity(equality_field_ids.len());
    for &fid in equality_field_ids {
        let target_field = table_schema
            .fields()
            .iter()
            .find(|f| extract_arrow_field_id(f) == Some(fid))
            .ok_or_else(|| {
                TableError::UnreadableEncryptedDeleteColumn(format!(
                    "field_id {} not found in target table schema",
                    fid
                ))
            })?;
        target_column_names.push(target_field.name().clone());
        target_types.push(target_field.data_type().clone());
    }

    let mut options = ArrowReaderOptions::new();
    if let Some(props) = decryption_props {
        options = options.with_file_decryption_properties(props);
    }
    let builder = ParquetRecordBatchReaderBuilder::try_new_with_options(bytes, options)
        .map_err(|e| TableError::UnreadableEncryptedDeleteColumn(e.to_string()))?;
    if is_none_kms && crate::manager::parquet_file_has_any_encryption(builder.metadata()) {
        return Err(TableError::UnreadableEncryptedDeleteColumn(
            "KMS is disabled (kms.provider = 'none') and cannot read an encrypted Iceberg equality delete file."
                .to_string(),
        ));
    }

    let mut delete_col_names = Vec::with_capacity(equality_field_ids.len());
    for (&fid, target_name) in equality_field_ids.iter().zip(target_column_names.iter()) {
        let col_idx =
            find_parquet_column_index(&builder, Some(fid), target_name).ok_or_else(|| {
                TableError::UnreadableEncryptedDeleteColumn(format!(
                    "Equality delete column '{}' (field_id={}) missing from delete file",
                    target_name, fid
                ))
            })?;
        delete_col_names.push(builder.schema().field(col_idx).name().clone());
    }

    let mut leaf_indices = Vec::new();
    for (leaf_idx, col_descr) in builder.parquet_schema().columns().iter().enumerate() {
        if let Some(top) = col_descr.path().parts().first()
            && delete_col_names.iter().any(|n| n == top)
        {
            leaf_indices.push(leaf_idx);
        }
    }
    let mask = ProjectionMask::leaves(builder.parquet_schema(), leaf_indices);
    let reader = builder
        .with_projection(mask)
        .build()
        .map_err(|e| TableError::UnreadableEncryptedDeleteColumn(e.to_string()))?;

    let sort_fields: Vec<SortField> = target_types.iter().cloned().map(SortField::new).collect();
    let converter = RowConverter::new(sort_fields.clone())
        .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))?;
    let mut deleted_rows = HashSet::new();

    for batch_res in reader {
        let batch =
            batch_res.map_err(|e| TableError::UnreadableEncryptedDeleteColumn(e.to_string()))?;
        if batch.num_rows() == 0 {
            continue;
        }

        let arrays = collect_and_cast_columns(&batch, &delete_col_names, &target_types)?;
        let rows = converter
            .convert_columns(&arrays)
            .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))?;
        for row_idx in 0..batch.num_rows() {
            deleted_rows.insert(rows.row(row_idx).as_ref().to_vec());
        }
    }

    Ok(EqualityDeleteSet {
        equality_field_ids: equality_field_ids.to_vec(),
        target_column_names,
        target_types,
        sort_fields,
        deleted_rows,
    })
}

fn normalize_float_negative_zero(arr: ArrayRef) -> ArrayRef {
    match arr.data_type() {
        DataType::Float32 => {
            if let Some(f32_arr) = arr.as_any().downcast_ref::<Float32Array>() {
                let normalized: Float32Array = f32_arr
                    .iter()
                    .map(|opt| opt.map(|v| if v == 0.0 { 0.0f32 } else { v }))
                    .collect();
                Arc::new(normalized)
            } else {
                arr
            }
        }
        DataType::Float64 => {
            if let Some(f64_arr) = arr.as_any().downcast_ref::<Float64Array>() {
                let normalized: Float64Array = f64_arr
                    .iter()
                    .map(|opt| opt.map(|v| if v == 0.0 { 0.0f64 } else { v }))
                    .collect();
                Arc::new(normalized)
            } else {
                arr
            }
        }
        _ => arr,
    }
}

fn collect_and_cast_columns(
    batch: &RecordBatch,
    col_names: &[String],
    target_types: &[DataType],
) -> Result<Vec<ArrayRef>, TableError> {
    let mut arrays = Vec::with_capacity(col_names.len());
    for (col_name, target_dt) in col_names.iter().zip(target_types.iter()) {
        let arr = batch.column_by_name(col_name).ok_or_else(|| {
            TableError::UnreadableEncryptedDeleteColumn(format!(
                "Missing column '{}' in batch during equality delete evaluation",
                col_name
            ))
        })?;
        let typed_arr = if arr.data_type() == target_dt {
            arr.clone()
        } else {
            arrow::compute::cast(arr.as_ref(), target_dt)
                .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))?
        };
        arrays.push(normalize_float_negative_zero(typed_arr));
    }
    Ok(arrays)
}

/// Applies positional deletes (using global `batch_start_row_pos` within the data file)
/// and equality deletes against an aligned `RecordBatch` prior to masking and sampling caps.
pub fn filter_batch_mor_deletes(
    batch: &RecordBatch,
    batch_start_row_pos: u64,
    state: &MorDeleteState,
) -> Result<RecordBatch, TableError> {
    let num_rows = batch.num_rows();
    if state.is_empty() || num_rows == 0 {
        return Ok(batch.clone());
    }

    let mut keep = vec![true; num_rows];

    if !state.deleted_positions.is_empty() {
        for (i, slot) in keep.iter_mut().enumerate() {
            let global_pos = batch_start_row_pos + i as u64;
            if state.deleted_positions.contains(global_pos) {
                *slot = false;
            }
        }
    }

    for eq_set in &state.equality_sets {
        if eq_set.deleted_rows.is_empty() {
            continue;
        }
        for col_name in &eq_set.target_column_names {
            if batch.schema().index_of(col_name).is_err() {
                return Err(TableError::UnreadableEncryptedDeleteColumn(format!(
                    "Equality delete column '{}' missing from data batch",
                    col_name
                )));
            }
        }

        let arrays =
            collect_and_cast_columns(batch, &eq_set.target_column_names, &eq_set.target_types)?;
        let converter = RowConverter::new(eq_set.sort_fields.clone())
            .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))?;
        let rows = converter
            .convert_columns(&arrays)
            .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))?;

        for (i, slot) in keep.iter_mut().enumerate() {
            if *slot && eq_set.deleted_rows.contains(rows.row(i).as_ref()) {
                *slot = false;
            }
        }
    }

    if keep.iter().all(|&k| k) {
        return Ok(batch.clone());
    }

    let keep_mask = BooleanArray::from(keep);
    arrow::compute::filter_record_batch(batch, &keep_mask)
        .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))
}
