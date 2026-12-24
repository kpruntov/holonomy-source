// @trace TASK-078
// @trace TASK-013
// @trace TASK-040
// @trace TASK-041
// @trace TASK-042
// @trace TASK-101

use crate::audit::ring_buffer::{Action, AuditEvent, AuditRingBuffer};
use crate::ingestion::s3_client::{IngestionError, IngestionProvider};
use crate::manager::crypto_manager::CryptoManager;
use crate::manager::governance_manager::{GovernanceError, GovernanceManager};
use crate::manager::policy_manager::{PolicyError, PolicyManager};
use arrow::array::Array;
use arrow::record_batch::RecordBatch;
use chrono::Utc;
use std::sync::Arc;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ReadError {
    #[error(
        "Missing purpose metadata. A valid purpose string is required for all read/write operations."
    )]
    MissingPurpose,
    #[error("Policy error: {0}")]
    PolicyFailed(#[from] PolicyError),
    #[error("Governance error: {0}")]
    GovernanceFailed(#[from] GovernanceError),
    #[error("Ingestion error: {0:?}")]
    IngestionFailed(IngestionError),
    #[error("Crypto error: {0}")]
    CryptoFailed(#[from] crate::manager::crypto_manager::CryptoError),
    #[error("Audit error: failed to record critical security audit event")]
    AuditFailed,
}

impl From<IngestionError> for ReadError {
    fn from(e: IngestionError) -> Self {
        ReadError::IngestionFailed(e)
    }
}

pub struct ReadOrchestrator {
    audit_buffer: Arc<AuditRingBuffer>,
    s3_client: Arc<dyn IngestionProvider>,
    crypto_manager: Arc<CryptoManager>,
    policy_manager: Arc<PolicyManager>,
    governance_manager: Arc<GovernanceManager>,
    storage_endpoint: Option<String>,
}

impl ReadOrchestrator {
    pub fn new(
        audit_buffer: Arc<AuditRingBuffer>,
        s3_client: Arc<dyn IngestionProvider>,
        crypto_manager: Arc<CryptoManager>,
        policy_manager: Arc<PolicyManager>,
        governance_manager: Arc<GovernanceManager>,
    ) -> Self {
        Self {
            audit_buffer,
            s3_client,
            crypto_manager,
            policy_manager,
            governance_manager,
            storage_endpoint: None,
        }
    }

    /// Configures the storage endpoint used for mock-target containment checks.
    pub fn with_storage_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.storage_endpoint = endpoint;
        self
    }

    /// Warning: This function allocates contiguous memory by concatenating all chunks.
    /// Massive data retrieval should strictly prefer `scan()`.
    #[allow(clippy::too_many_arguments)]
    pub async fn read(
        &self,
        target: &str,
        purpose: Option<&str>,
        user_ctx: &crate::auth::jwt_validator::UserContext,
        column_to_read: &str,
        contract_json: Option<&str>,
        assumed_role: Option<&str>,
        fail_closed_mode: Option<crate::manager::governance_manager::FailClosedMode>,
    ) -> Result<Arc<dyn Array>, ReadError> {
        let user_hash = user_ctx.identity();
        // LF-013: Guard Purpose
        let valid_purpose = match purpose {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => return Err(ReadError::MissingPurpose),
        };

        // Governance / Policy Checks
        let policies = self.policy_manager.discover_policies(target)?;
        self.policy_manager.verify_signatures(&policies)?;
        let merged_policy = self.policy_manager.merge_layers(&policies)?;

        GovernanceManager::check_credential_constraints(
            user_ctx,
            &merged_policy,
            Some(valid_purpose),
        )?;
        crate::manager::enforce_mock_read_guard(
            &self.crypto_manager,
            user_ctx,
            target,
            self.storage_endpoint.as_deref(),
        )
        .map_err(|e| {
            ReadError::CryptoFailed(crate::manager::crypto_manager::CryptoError::KmsFailed(e))
        })?;
        let is_guardrail_only =
            crate::manager::policy_manager::PolicyManager::is_guardrail_only(&merged_policy);
        if self.crypto_manager.is_none_kms() && !is_guardrail_only {
            return Err(ReadError::CryptoFailed(
                crate::manager::crypto_manager::CryptoError::KmsFailed(
                    "KMS is disabled (kms.provider = 'none'); reading requires an explicit encryption.mode = 'guardrail_only' policy with no required encrypted columns."
                        .to_string(),
                ),
            ));
        }
        if is_guardrail_only {
            GovernanceManager::resolve_active_role(
                user_ctx,
                &merged_policy,
                assumed_role,
                Some(valid_purpose),
            )?;
        }

        // @trace TASK-059, TASK-061: Fetch FileDecryptionProperties (omitted under kms=none so
        // plaintext-footer encrypted files deterministically hit the explicit audit+reject guard)
        let decryption_props = if self.crypto_manager.is_none_kms() {
            None
        } else {
            match self
                .crypto_manager
                .get_decryption_properties(None, Some(user_hash.to_string()))
            {
                Ok(props) => Some(props),
                Err(e) => {
                    let event = AuditEvent {
                        timestamp: Utc::now(),
                        user_hash: user_hash.to_string(),
                        trust_level: user_ctx.trust_level,
                        file_signature: target.to_string(),
                        accessed_columns: None,
                        business_purpose: valid_purpose.to_string(),
                        action: Action::Read,
                    };
                    self.audit_buffer.push(event);
                    return Err(ReadError::CryptoFailed(e));
                }
            }
        };

        // @trace TASK-059: Native Parquet PME Decoding
        let async_reader = crate::ingestion::s3_client::S3AsyncFileReader::new(
            self.s3_client.clone(),
            target.to_string(),
            decryption_props.clone(),
        );
        let mut options = parquet::arrow::arrow_reader::ArrowReaderOptions::new();
        if let Some(props) = decryption_props {
            options = options.with_file_decryption_properties(props);
        }
        let mut builder =
            match parquet::arrow::async_reader::ParquetRecordBatchStreamBuilder::new_with_options(
                async_reader,
                options,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    if e.to_string().contains("KMS Failed") {
                        let event = AuditEvent {
                            timestamp: Utc::now(),
                            user_hash: user_hash.to_string(),
                            trust_level: user_ctx.trust_level,
                            file_signature: target.to_string(),
                            accessed_columns: None,
                            business_purpose: valid_purpose.to_string(),
                            action: Action::Read,
                        };
                        self.audit_buffer.push(event);
                        let raw = e.to_string();
                        let cleaned = raw
                            .split_once("KMS Failed: ")
                            .map(|(_, rest)| rest.to_string())
                            .unwrap_or(raw);
                        return Err(ReadError::CryptoFailed(
                            crate::manager::crypto_manager::CryptoError::KmsFailed(cleaned),
                        ));
                    } else {
                        return Err(ReadError::IngestionFailed(IngestionError::Parquet(e)));
                    }
                }
            };

        // Parse Parquet Footer from the decrypted builder
        let metadata = builder.metadata().clone();
        if self.crypto_manager.is_none_kms()
            && crate::manager::parquet_file_has_any_encryption(&metadata)
        {
            let event = AuditEvent {
                timestamp: Utc::now(),
                user_hash: user_hash.to_string(),
                trust_level: user_ctx.trust_level,
                file_signature: target.to_string(),
                accessed_columns: Some(vec![column_to_read.to_string()]),
                business_purpose: valid_purpose.to_string(),
                action: Action::Read,
            };
            self.audit_buffer.push(event);
            return Err(ReadError::CryptoFailed(
                crate::manager::crypto_manager::CryptoError::KmsFailed(
                    "KMS is disabled (kms.provider = 'none') and cannot read an encrypted Parquet file."
                        .to_string(),
                ),
            ));
        }
        let num_rows = metadata.file_metadata().num_rows() as usize;

        // Resolve target unified schema and optional contract tags
        let mut contract_tags: Vec<String> = Vec::new();
        let unified_schema = if let Some(json) = contract_json {
            let validator = crate::linter::validator::Validator::from_json(json)
                .map_err(|e| ReadError::IngestionFailed(IngestionError::ParseFailed(e)))?;
            if let Some(col_def) = validator
                .contract
                .columns
                .iter()
                .find(|c| c.name == column_to_read)
                && let Some(ref tags) = col_def.tags
            {
                contract_tags.extend(tags.iter().cloned());
            }
            Some(
                validator
                    .to_arrow_schema()
                    .map_err(|e| ReadError::IngestionFailed(IngestionError::ParseFailed(e)))?,
            )
        } else {
            None
        };

        let file_cols: Vec<String> = metadata
            .file_metadata()
            .schema_descr()
            .columns()
            .iter()
            .map(|c| c.name().to_string())
            .collect();

        let mut policy_predicates = Vec::new();
        let mut hidden_cols = Vec::new();
        let mut sampling_cap: Option<u64> = None;
        let role_resolution =
            crate::manager::governance_manager::GovernanceManager::resolve_active_role(
                user_ctx,
                &merged_policy,
                assumed_role,
                Some(valid_purpose),
            );
        let active_role_opt = match role_resolution {
            Ok(active_role) => Some(active_role),
            Err(err) => {
                if is_guardrail_only
                    || user_ctx
                        .principals
                        .iter()
                        .any(|p| merged_policy.principals.contains_key(p))
                {
                    return Err(ReadError::GovernanceFailed(err));
                }
                None
            }
        };
        if let Some(active_role) = active_role_opt
            && let Some(role_policy) = merged_policy.principals.get(active_role)
        {
            sampling_cap = role_policy.sampling_cap;
            for filter_str in &role_policy.global_row_filters {
                let pred = crate::ingestion::s3_client::Predicate::parse_filter(filter_str)
                    .ok_or_else(|| {
                        ReadError::GovernanceFailed(GovernanceError::AccessDenied(format!(
                            "Unparseable global row filter '{}'",
                            filter_str
                        )))
                    })?;
                let col = pred.column().to_string();
                if !file_cols.contains(&col) {
                    return Err(ReadError::GovernanceFailed(
                        crate::manager::governance_manager::GovernanceError::AccessDenied(format!(
                            "Global row filter references missing column '{}'",
                            col
                        )),
                    ));
                }
                policy_predicates.push(pred);
                if !hidden_cols.contains(&col) {
                    hidden_cols.push(col);
                }
            }
            for filter_str in &role_policy.selective_row_filters {
                let pred = crate::ingestion::s3_client::Predicate::parse_filter(filter_str)
                    .ok_or_else(|| {
                        ReadError::GovernanceFailed(GovernanceError::AccessDenied(format!(
                            "Unparseable selective row filter '{}'",
                            filter_str
                        )))
                    })?;
                let col = pred.column().to_string();
                if file_cols.contains(&col) {
                    policy_predicates.push(pred);
                    if !hidden_cols.contains(&col) {
                        hidden_cols.push(col);
                    }
                }
            }
        }

        if !file_cols.contains(&column_to_read.to_string())
            && let Some(us) = &unified_schema
            && let Ok(field) = us.field_with_name(column_to_read)
        {
            if (is_guardrail_only
                || crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                    &merged_policy,
                    column_to_read,
                    &contract_tags,
                ))
                && active_role_opt.is_none()
            {
                GovernanceManager::resolve_active_role(
                    user_ctx,
                    &merged_policy,
                    assumed_role,
                    Some(valid_purpose),
                )?;
            }

            let mut row_count = if policy_predicates.is_empty() {
                num_rows
            } else {
                let mut filter_indices = Vec::new();
                for col in &hidden_cols {
                    for leaf_idx in crate::manager::parquet_leaf_indices_for_column(
                        builder.parquet_schema(),
                        col,
                    ) {
                        if !filter_indices.contains(&leaf_idx) {
                            filter_indices.push(leaf_idx);
                        }
                    }
                }
                let mask = parquet::arrow::ProjectionMask::leaves(
                    builder.parquet_schema(),
                    filter_indices,
                );
                let valid_row_groups = crate::ingestion::s3_client::S3Client::get_pruned_row_groups(
                    &metadata,
                    hidden_cols.first().map(String::as_str).unwrap_or(""),
                    &policy_predicates,
                );
                builder = builder
                    .with_projection(mask)
                    .with_row_groups(valid_row_groups);
                let mut stream = builder
                    .build()
                    .map_err(|e| ReadError::IngestionFailed(IngestionError::Parquet(e)))?;
                use futures::stream::StreamExt;
                let mut surviving = 0usize;
                while let Some(batch_result) = stream.next().await {
                    let mut current_batch = batch_result
                        .map_err(|e| ReadError::IngestionFailed(IngestionError::Parquet(e)))?;
                    for pred in &policy_predicates {
                        if let Some(col_array) = current_batch.column_by_name(pred.column()) {
                            let row_mask =
                                crate::governance::simd_ops::GovernanceEngine::evaluate_filter(
                                    col_array, pred,
                                )
                                .map_err(|e| {
                                    ReadError::GovernanceFailed(GovernanceError::AccessDenied(
                                        e.to_string(),
                                    ))
                                })?;
                            current_batch =
                                arrow::compute::filter_record_batch(&current_batch, &row_mask)
                                    .map_err(|e| {
                                        ReadError::IngestionFailed(IngestionError::ParseFailed(
                                            e.to_string(),
                                        ))
                                    })?;
                        } else {
                            return Err(ReadError::GovernanceFailed(
                                GovernanceError::AccessDenied(format!(
                                    "Access Denied: Row filter references missing column '{}'",
                                    pred.column()
                                )),
                            ));
                        }
                    }
                    surviving += current_batch.num_rows();
                    if let Some(cap) = sampling_cap
                        && (surviving as u64) >= cap
                    {
                        surviving = cap as usize;
                        break;
                    }
                }
                surviving
            };
            if let Some(cap) = sampling_cap {
                row_count = row_count.min(cap as usize);
            }
            let event = AuditEvent {
                timestamp: Utc::now(),
                user_hash: user_hash.to_string(),
                trust_level: user_ctx.trust_level,
                file_signature: target.to_string(),
                accessed_columns: Some(vec![column_to_read.to_string()]),
                business_purpose: valid_purpose.to_string(),
                action: Action::Read,
            };
            self.audit_buffer.push(event);
            let null_array = arrow::array::new_null_array(field.data_type(), row_count);
            return Ok(Arc::new(null_array) as Arc<dyn Array>);
        }

        let file_schema = builder.schema().clone();
        if file_schema
            .fields()
            .iter()
            .position(|f| f.name() == column_to_read)
            .is_none()
        {
            return Err(ReadError::IngestionFailed(IngestionError::ParseFailed(
                "Column not found".to_string(),
            )));
        }

        let mut projected_indices = crate::manager::parquet_leaf_indices_for_column(
            builder.parquet_schema(),
            column_to_read,
        );
        for col in &hidden_cols {
            for idx in
                crate::manager::parquet_leaf_indices_for_column(builder.parquet_schema(), col)
            {
                if !projected_indices.contains(&idx) {
                    projected_indices.push(idx);
                }
            }
        }

        let mask =
            parquet::arrow::ProjectionMask::leaves(builder.parquet_schema(), projected_indices);
        let valid_row_groups = crate::ingestion::s3_client::S3Client::get_pruned_row_groups(
            &metadata,
            column_to_read,
            &policy_predicates,
        );
        builder = builder
            .with_projection(mask)
            .with_row_groups(valid_row_groups);

        let mut stream = builder
            .build()
            .map_err(|e| ReadError::IngestionFailed(IngestionError::Parquet(e)))?;

        use futures::stream::StreamExt;
        let mut arrays = Vec::new();
        while let Some(batch_result) = stream.next().await {
            let record_batch =
                batch_result.map_err(|e| ReadError::IngestionFailed(IngestionError::Parquet(e)))?;

            let mut current_batch = record_batch;
            for pred in &policy_predicates {
                if let Some(col_array) = current_batch.column_by_name(pred.column()) {
                    let mask = crate::governance::simd_ops::GovernanceEngine::evaluate_filter(
                        col_array, pred,
                    )
                    .map_err(|e| {
                        ReadError::GovernanceFailed(
                            crate::manager::governance_manager::GovernanceError::AccessDenied(
                                e.to_string(),
                            ),
                        )
                    })?;
                    let filtered_arrays = current_batch
                        .columns()
                        .iter()
                        .map(|arr| arrow::compute::filter(arr.as_ref(), &mask))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| {
                            ReadError::IngestionFailed(IngestionError::ParseFailed(e.to_string()))
                        })?;
                    current_batch = RecordBatch::try_new(current_batch.schema(), filtered_arrays)
                        .map_err(|e| {
                        ReadError::IngestionFailed(IngestionError::ParseFailed(e.to_string()))
                    })?;
                } else {
                    return Err(ReadError::GovernanceFailed(
                        crate::manager::governance_manager::GovernanceError::AccessDenied(format!(
                            "Access Denied: Row filter references missing column '{}'",
                            pred.column()
                        )),
                    ));
                }
            }

            if let Some(idx) = current_batch
                .schema()
                .fields()
                .iter()
                .position(|f| f.name() == column_to_read)
                && current_batch.num_rows() > 0
            {
                arrays.push(current_batch.column(idx).clone());
            }
        }

        if arrays.is_empty() {
            return Err(ReadError::IngestionFailed(IngestionError::ParseFailed(
                "No batches found".to_string(),
            )));
        }

        let mut refs = Vec::new();
        for arr in &arrays {
            refs.push(arr.as_ref());
        }

        let decrypted_array = arrow::compute::concat(&refs)
            .map_err(|e| ReadError::IngestionFailed(IngestionError::ParseFailed(e.to_string())))?;

        // Extract physical encryption status across all row groups and Parquet leaves
        let is_physically_encrypted =
            crate::manager::is_parquet_column_physically_encrypted(&metadata, column_to_read);

        // Merge semantic tags from contract and Parquet footer KV metadata
        let mut column_tags = contract_tags;
        if let Some(kv_meta) = metadata.file_metadata().key_value_metadata() {
            let tag_key = format!("holonomy.tags.{}", column_to_read);
            for kv in kv_meta {
                if kv.key == tag_key
                    && let Some(val) = &kv.value
                {
                    for tag in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if !column_tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                            column_tags.push(tag.to_string());
                        }
                    }
                }
            }
        }

        // LF-007: SIMD RLS & Masking
        let mut output_array = self.governance_manager.apply_rls(
            decrypted_array,
            user_ctx,
            &merged_policy,
            column_to_read,
            assumed_role,
            Some(valid_purpose),
            fail_closed_mode,
            is_physically_encrypted,
            &column_tags,
        )?;
        if let Some(cap) = sampling_cap
            && (output_array.len() as u64) > cap
        {
            output_array = output_array.slice(0, cap as usize);
        }

        // LF-019: Async Fire Audit Event
        let event = AuditEvent {
            timestamp: Utc::now(),
            user_hash: user_hash.to_string(),
            trust_level: user_ctx.trust_level,
            file_signature: target.to_string(),
            accessed_columns: Some(vec![column_to_read.to_string()]),
            business_purpose: valid_purpose.to_string(),
            action: Action::Read,
        };

        self.audit_buffer.push(event);

        // LF-015: Export Arrow Pointers (Zero-Copy)
        Ok(output_array)
    }
}
