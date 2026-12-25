// @trace TASK-122
// @trace TASK-013
// @trace TASK-118
pub mod channel_writer;
pub mod crypto_manager;
pub mod governance_manager;
pub mod license_manager;
pub mod policy_manager;
pub mod read_orchestrator;
pub mod reencrypt;
#[rustfmt::skip]
pub mod scan_orchestrator;
pub mod sidecar;
pub mod write_orchestrator;

use crate::auth::jwt_validator::{IdentityTrustLevel, UserContext};
use crate::local_kms::mock_guard::guard_mock_target;
use crate::manager::crypto_manager::CryptoManager;
use parquet::file::metadata::ParquetMetaData;
use parquet::schema::types::SchemaDescriptor;

/// Returns all Parquet leaf column indices belonging to `top_level_col` (handles nested types).
pub fn parquet_leaf_indices_for_column(
    schema_descr: &SchemaDescriptor,
    top_level_col: &str,
) -> Vec<usize> {
    schema_descr
        .columns()
        .iter()
        .enumerate()
        .filter_map(|(idx, col_descr)| {
            (col_descr.path().parts().first().map(String::as_str) == Some(top_level_col))
                .then_some(idx)
        })
        .collect()
}

/// Returns `true` when any leaf belonging to `top_level_col` is encrypted in any row group.
pub fn is_parquet_column_physically_encrypted(
    metadata: &ParquetMetaData,
    top_level_col: &str,
) -> bool {
    let leaf_indices =
        parquet_leaf_indices_for_column(metadata.file_metadata().schema_descr(), top_level_col);
    if leaf_indices.is_empty() {
        return false;
    }
    metadata.row_groups().iter().any(|rg| {
        leaf_indices
            .iter()
            .any(|&idx| idx < rg.num_columns() && rg.column(idx).crypto_metadata().is_some())
    })
}

/// Returns `true` when any column in any row group carries Parquet encryption metadata.
pub fn parquet_file_has_any_encryption(metadata: &ParquetMetaData) -> bool {
    metadata.row_groups().iter().any(|rg| {
        rg.columns()
            .iter()
            .any(|col| col.crypto_metadata().is_some())
    })
}

/// Fails closed when mock KMS or mock auth targets a non-local/non-loopback URI on reads/scans.
pub(crate) fn enforce_mock_read_guard(
    crypto_manager: &CryptoManager,
    user_ctx: &UserContext,
    target_uri: &str,
    storage_endpoint: Option<&str>,
) -> Result<(), String> {
    if crypto_manager.requires_target_uri_guard()
        || user_ctx.trust_level == IdentityTrustLevel::Mock
    {
        let effective_endpoint = storage_endpoint.or_else(|| crypto_manager.mock_guard_endpoint());
        guard_mock_target(Some(target_uri), effective_endpoint, "Read")
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
