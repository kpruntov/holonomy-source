use crate::table::TableError;
use arrow::array::{Array, ArrayRef};
use arrow::datatypes::{Field, Schema, SchemaRef};
use arrow::record_batch::RecordBatch;
use parquet::file::metadata::ParquetMetaData;
use std::collections::HashMap;
use std::sync::Arc;

/// Arrow field metadata key recognized by `parquet-rs` to embed Parquet `SchemaElement.field_id`.
pub const PARQUET_FIELD_ID_META_KEY: &str = "PARQUET:field_id";

/// Extracts an integer `PARQUET:field_id` from an Arrow `Field`'s metadata, if valid.
pub fn extract_arrow_field_id(field: &Field) -> Option<i32> {
    field
        .metadata()
        .get(PARQUET_FIELD_ID_META_KEY)
        .and_then(|v| v.trim().parse::<i32>().ok())
}

/// Clones `schema` with `"PARQUET:field_id"` attached to every top-level field.
/// Fails closed with `TableError::MissingFieldId` if any schema column has no ID mapping.
pub fn embed_parquet_field_ids(
    schema: &Schema,
    field_id_map: &HashMap<String, i32>,
) -> Result<SchemaRef, TableError> {
    let mut updated_fields = Vec::with_capacity(schema.fields().len());

    for field in schema.fields() {
        if matches!(
            field.data_type(),
            arrow::datatypes::DataType::Struct(_)
                | arrow::datatypes::DataType::List(_)
                | arrow::datatypes::DataType::LargeList(_)
                | arrow::datatypes::DataType::FixedSizeList(_, _)
                | arrow::datatypes::DataType::ListView(_)
                | arrow::datatypes::DataType::LargeListView(_)
                | arrow::datatypes::DataType::Map(_, _)
                | arrow::datatypes::DataType::Union(_, _)
        ) {
            return Err(TableError::SchemaAlignmentFailed(format!(
                "Nested/complex column '{}' ({:?}) requires recursive field_id embedding (not yet supported)",
                field.name(),
                field.data_type()
            )));
        }
        let field_id = field_id_map
            .get(field.name())
            .copied()
            .or_else(|| extract_arrow_field_id(field))
            .ok_or_else(|| TableError::MissingFieldId(field.name().clone()))?;

        let mut metadata = field.metadata().clone();
        metadata.insert(PARQUET_FIELD_ID_META_KEY.to_string(), field_id.to_string());
        updated_fields.push(Arc::new(field.as_ref().clone().with_metadata(metadata)));
    }

    Ok(Arc::new(Schema::new_with_metadata(
        updated_fields,
        schema.metadata().clone(),
    )))
}

/// Re-wraps `batch` with an Arrow schema carrying `"PARQUET:field_id"` metadata on every column.
pub fn embed_batch_field_ids(
    batch: &RecordBatch,
    field_id_map: &HashMap<String, i32>,
) -> Result<RecordBatch, TableError> {
    let updated_schema = embed_parquet_field_ids(batch.schema().as_ref(), field_id_map)?;
    RecordBatch::try_new(updated_schema, batch.columns().to_vec())
        .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))
}

/// Per-column mapping between a logical target Iceberg table column and its physical
/// counterpart in a specific historical Parquet data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMappingEntry {
    pub target_field_index: usize,
    pub target_name: String,
    pub field_id: Option<i32>,
    pub physical_column_index: Option<usize>,
    pub physical_column_name: Option<String>,
    pub is_physically_encrypted: bool,
}

/// Resolved column mapping for one Parquet data file against a target Iceberg table schema.
#[derive(Debug, Clone, Default)]
pub struct TableFieldMapping {
    pub entries: Vec<FieldMappingEntry>,
}

impl TableFieldMapping {
    pub fn entry_by_target_name(&self, name: &str) -> Option<&FieldMappingEntry> {
        self.entries.iter().find(|e| e.target_name == name)
    }

    pub fn entry_by_field_id(&self, field_id: i32) -> Option<&FieldMappingEntry> {
        self.entries.iter().find(|e| e.field_id == Some(field_id))
    }

    /// Returns a map of logical column name -> whether that column is physically encrypted
    /// in the source Parquet file. Absent evolved columns map to `false`.
    pub fn physical_encryption_map(&self) -> HashMap<String, bool> {
        self.entries
            .iter()
            .map(|e| (e.target_name.clone(), e.is_physically_encrypted))
            .collect()
    }
}

/// Resolves logical Iceberg table columns to physical Parquet columns using `PARQUET:field_id`
/// (with name-based fallback only when field IDs are absent on either the target or the legacy file).
pub fn resolve_field_id_mapping(
    table_schema: &Schema,
    file_metadata: &ParquetMetaData,
    file_arrow_schema: &Schema,
) -> TableFieldMapping {
    let mut parquet_name_to_id: HashMap<String, i32> = HashMap::new();
    for root_field in file_metadata
        .file_metadata()
        .schema_descr()
        .root_schema()
        .get_fields()
    {
        let basic = root_field.get_basic_info();
        if basic.has_id() {
            parquet_name_to_id.insert(basic.name().to_string(), basic.id());
        }
    }

    let mut physical_by_field_id: HashMap<i32, usize> = HashMap::new();
    let mut physical_by_name: HashMap<String, usize> = HashMap::new();
    for (idx, field) in file_arrow_schema.fields().iter().enumerate() {
        physical_by_name.insert(field.name().clone(), idx);
        let fid = parquet_name_to_id
            .get(field.name())
            .copied()
            .or_else(|| extract_arrow_field_id(field));
        if let Some(id) = fid {
            physical_by_field_id.insert(id, idx);
        }
    }

    let file_has_field_ids = !physical_by_field_id.is_empty();

    let mut entries = Vec::with_capacity(table_schema.fields().len());
    for (target_idx, target_field) in table_schema.fields().iter().enumerate() {
        let target_fid = extract_arrow_field_id(target_field);

        // When both target schema and Parquet file carry field IDs, match strictly by field_id
        // so dropped-then-readded columns sharing an old name never collide.
        let physical_column_index = if let Some(fid) = target_fid
            && file_has_field_ids
        {
            physical_by_field_id.get(&fid).copied()
        } else {
            physical_by_name.get(target_field.name()).copied()
        };

        let physical_column_name =
            physical_column_index.map(|idx| file_arrow_schema.field(idx).name().clone());

        let is_physically_encrypted = if let Some(phys_name) = physical_column_name.as_deref()
            && !file_metadata.row_groups().is_empty()
        {
            file_metadata.row_groups().iter().all(|rg| {
                let mut matching_leaves = rg.columns().iter().filter(|col_meta| {
                    col_meta
                        .column_descr()
                        .path()
                        .parts()
                        .first()
                        .map(String::as_str)
                        == Some(phys_name)
                });
                let Some(first_leaf) = matching_leaves.next() else {
                    return false;
                };
                first_leaf.crypto_metadata().is_some()
                    && matching_leaves.all(|c| c.crypto_metadata().is_some())
            })
        } else {
            false
        };

        entries.push(FieldMappingEntry {
            target_field_index: target_idx,
            target_name: target_field.name().clone(),
            field_id: target_fid,
            physical_column_index,
            physical_column_name,
            is_physically_encrypted,
        });
    }

    TableFieldMapping { entries }
}

/// Aligns a physical Parquet `RecordBatch` to `target_schema` via `mapping`:
/// renames renamed columns to their target names, casts safely if evolved types widened,
/// and fills newly evolved missing columns with typed null arrays.
pub fn align_batch_to_table_schema(
    batch: &RecordBatch,
    target_schema: &SchemaRef,
    mapping: &TableFieldMapping,
) -> Result<RecordBatch, TableError> {
    let mut out_fields = Vec::with_capacity(target_schema.fields().len());
    let mut out_arrays: Vec<ArrayRef> = Vec::with_capacity(target_schema.fields().len());

    for target_field in target_schema.fields() {
        let mapped_phys_name = mapping
            .entry_by_target_name(target_field.name())
            .and_then(|e| e.physical_column_name.as_deref());

        let source_col = mapped_phys_name
            .and_then(|phys_name| batch.column_by_name(phys_name))
            .or_else(|| {
                // Only fall back to exact name if mapping entry didn't exist (e.g. unmapped passthrough)
                if mapping.entry_by_target_name(target_field.name()).is_none() {
                    batch.column_by_name(target_field.name())
                } else {
                    None
                }
            });

        if let Some(arr) = source_col {
            let aligned_arr = if arr.data_type() == target_field.data_type() {
                arr.clone()
            } else {
                arrow::compute::cast(arr.as_ref(), target_field.data_type()).map_err(|e| {
                    TableError::SchemaAlignmentFailed(format!(
                        "Failed casting column '{}' from {:?} to {:?}: {}",
                        target_field.name(),
                        arr.data_type(),
                        target_field.data_type(),
                        e
                    ))
                })?
            };
            let is_nullable = target_field.is_nullable() || aligned_arr.null_count() > 0;
            out_fields.push(Arc::new(
                target_field.as_ref().clone().with_nullable(is_nullable),
            ));
            out_arrays.push(aligned_arr);
        } else {
            let null_arr = arrow::array::new_null_array(target_field.data_type(), batch.num_rows());
            out_fields.push(Arc::new(target_field.as_ref().clone().with_nullable(true)));
            out_arrays.push(null_arr);
        }
    }

    let out_schema = Arc::new(Schema::new_with_metadata(
        out_fields,
        target_schema.metadata().clone(),
    ));
    RecordBatch::try_new(out_schema, out_arrays)
        .map_err(|e| TableError::SchemaAlignmentFailed(e.to_string()))
}
