// @trace TASK-078



// @trace TASK-052



// @trace TASK-101



// @trace TASK-123



// @trace TASK-124



use crate::audit::ring_buffer::AuditRingBuffer;



use crate::ingestion::s3_client::IngestionProvider;



use crate::manager::crypto_manager::CryptoManager;



use crate::manager::governance_manager::GovernanceManager;



use crate::manager::policy_manager::PolicyManager;



use arrow::array::RecordBatchReader;



use arrow::datatypes::SchemaRef;



use arrow::error::ArrowError;



use arrow::record_batch::RecordBatch;



use std::sync::Arc;



pub struct ScanOrchestrator {

    _audit_buffer: Arc<AuditRingBuffer>,



    _s3_client: Arc<dyn IngestionProvider>,



    _crypto_manager: Arc<CryptoManager>,



    _policy_manager: Arc<PolicyManager>,



    _governance_manager: Arc<GovernanceManager>,

    storage_endpoint: Option<String>,

}



pub struct ScanIterator {

    receiver: tokio::sync::mpsc::Receiver<Result<RecordBatch, ArrowError>>,



    schema: SchemaRef,

}



impl Iterator for ScanIterator {

    type Item = Result<RecordBatch, ArrowError>;



    fn next(&mut self) -> Option<Self::Item> {

        self.receiver.blocking_recv()

    }

}



impl RecordBatchReader for ScanIterator {

    fn schema(&self) -> SchemaRef {

        self.schema.clone()

    }

}



impl ScanOrchestrator {

    pub fn new(

        _audit_buffer: Arc<AuditRingBuffer>,



        _s3_client: Arc<dyn IngestionProvider>,



        _crypto_manager: Arc<CryptoManager>,



        _policy_manager: Arc<PolicyManager>,



        _governance_manager: Arc<GovernanceManager>,

    ) -> Self {

        Self {

            _audit_buffer,



            _s3_client,



            _crypto_manager,



            _policy_manager,



            _governance_manager,

            storage_endpoint: None,

        }

    }

    /// Configures the storage endpoint used for mock-target containment checks.
    pub fn with_storage_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.storage_endpoint = endpoint;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_scan_caller_predicates(
        predicates: &[crate::ingestion::s3_client::Predicate],
        metadata: &parquet::file::metadata::ParquetMetaData,
        contract_tags_by_col: &std::collections::HashMap<String, Vec<String>>,
        user_ctx: &crate::auth::jwt_validator::UserContext,
        merged_policy: &crate::policy::manifest::PolicyManifest,
        assumed_role: Option<&str>,
        valid_purpose: &str,
        is_guardrail_only: bool,
    ) -> Result<(), String> {
        if predicates.is_empty() {
            return Ok(());
        }
        let kv_meta = metadata.file_metadata().key_value_metadata();
        for pred in predicates {
            let col_name = pred.column();
            let mut tags = contract_tags_by_col
                .get(col_name)
                .cloned()
                .unwrap_or_default();
            if let Some(kvs) = kv_meta {
                let tag_key = format!("holonomy.tags.{}", col_name);
                for kv in kvs {
                    if kv.key == tag_key
                        && let Some(val) = &kv.value
                    {
                        for tag in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if !tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                                tags.push(tag.to_string());
                            }
                        }
                    }
                }
            }
            let is_phys_enc =
                crate::manager::is_parquet_column_physically_encrypted(metadata, col_name);
            let is_policy_enc =
                crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                    merged_policy,
                    col_name,
                    &tags,
                );
            crate::manager::governance_manager::GovernanceManager::ensure_column_filter_allowed(
                user_ctx,
                merged_policy,
                col_name,
                assumed_role,
                Some(valid_purpose),
                is_phys_enc || is_policy_enc,
                &tags,
            )
            .map_err(|e| e.to_string())?;
            if is_guardrail_only
                && crate::manager::governance_manager::GovernanceManager::is_column_masked_non_plaintext(
                    user_ctx,
                    merged_policy,
                    col_name,
                    assumed_role,
                    Some(valid_purpose),
                    &tags,
                )
                .map_err(|e| e.to_string())?
            {
                return Err(format!(
                    "Access Denied: Caller filter on masked column '{}' is forbidden without PLAINTEXT access",
                    col_name
                ));
            }
        }
        Ok(())
    }



    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub async fn scan(
        &self,
        targets: Vec<String>,
        purpose: Option<&str>,
        user_ctx: &crate::auth::jwt_validator::UserContext,
        columns: Option<Vec<String>>,
        predicates: &[crate::ingestion::s3_client::Predicate],
        contract_json: Option<&str>,
        target_schema: Option<SchemaRef>,
        assumed_role: Option<&str>,
        fail_closed_mode: Option<crate::manager::governance_manager::FailClosedMode>,
    ) -> Result<Box<dyn RecordBatchReader + Send>, String> {

        let user_hash = user_ctx.identity();



        let valid_purpose = match purpose {

            Some(p) if !p.trim().is_empty() => p.trim(),



            _ => return Err("Missing purpose".to_string()),

        };



        let first_target = targets.first().ok_or("No targets provided")?;



        // Governance / Policy Checks



        let policies = self

            ._policy_manager

            .discover_policies(first_target)

            .map_err(|e| e.to_string())?;



        self._policy_manager

            .verify_signatures(&policies)

            .map_err(|e| e.to_string())?;



        let merged_policy = self

            ._policy_manager

            .merge_layers(&policies)

            .map_err(|e| e.to_string())?;

        // Enforce homogeneous policy boundary across all targets in a multi-target scan
        for other_target in targets.iter().skip(1) {
            let other_policies = self
                ._policy_manager
                .discover_policies(other_target)
                .map_err(|e| e.to_string())?;

            self._policy_manager
                .verify_signatures(&other_policies)
                .map_err(|e| e.to_string())?;

            let other_merged = self
                ._policy_manager
                .merge_layers(&other_policies)
                .map_err(|e| e.to_string())?;

            if other_merged != merged_policy {
                return Err(format!(
                    "Heterogeneous policy boundary violation: target '{}' resolves to a different policy than '{}'",
                    other_target, first_target
                ));
            }
        }

        crate::manager::governance_manager::GovernanceManager::check_credential_constraints(
            user_ctx,
            &merged_policy,
            Some(valid_purpose),
        )
        .map_err(|e| e.to_string())?;
        for t in &targets {
            crate::manager::enforce_mock_read_guard(
                &self._crypto_manager,
                user_ctx,
                t,
                self.storage_endpoint.as_deref(),
            )?;
        }
        let is_guardrail_only =
            crate::manager::policy_manager::PolicyManager::is_guardrail_only(&merged_policy);
        let is_none_kms = self._crypto_manager.is_none_kms();
        if is_none_kms && !is_guardrail_only {
            return Err(
                "KMS is disabled (kms.provider = 'none'); scanning requires an explicit encryption.mode = 'guardrail_only' policy with no required encrypted columns."
                    .to_string(),
            );
        }
        if is_guardrail_only {
            crate::manager::governance_manager::GovernanceManager::resolve_active_role(
                user_ctx,
                &merged_policy,
                assumed_role,
                Some(valid_purpose),
            )
            .map_err(|e| e.to_string())?;
        }



        // 0. Fetch and apply DEK sidecar cache warming across every unique partition root (LF-057)
        let mut warmed_partitions = std::collections::HashSet::new();
        for t in &targets {
            let p_root = if let Some(idx) = t.rfind('/') {
                &t[..idx]
            } else {
                t.as_str()
            };
            if !warmed_partitions.insert(p_root.to_string()) {
                continue;
            }
            let sidecar_target = format!("{}/_holonomy_keys.json", p_root.trim_end_matches('/'));
            if let Ok(bytes) = self._s3_client.fetch_entire_file(&sidecar_target).await {
                let keys_opt =
                    serde_json::from_slice::<crate::manager::sidecar::SidecarMetadata>(&bytes)
                        .map(|m| m.keys)
                        .ok()
                        .or_else(|| {
                            serde_json::from_slice::<Vec<crate::manager::sidecar::SidecarKeyEntry>>(
                                &bytes,
                            )
                            .ok()
                        });
                if let Some(keys) = keys_opt {
                    self._crypto_manager
                        .warm_dek_cache(keys, Some(&user_hash), None)
                        .await;
                }
            }
        }



        // 1. Initialize Decryption Properties and Builder (Fetches and decrypts metadata automatically)



        let decryption_props = if is_none_kms {
            None
        } else {
            Some(
                self._crypto_manager
                    .get_decryption_properties(None, Some(user_hash.to_string()))
                    .map_err(|e| e.to_string())?,
            )
        };

        let async_reader = crate::ingestion::s3_client::S3AsyncFileReader::new(
            self._s3_client.clone(),
            first_target.to_string(),
            decryption_props.clone(),
        );

        let mut options = parquet::arrow::arrow_reader::ArrowReaderOptions::new();
        if let Some(ref props) = decryption_props {
            options = options.with_file_decryption_properties(props.clone());
        }



        let builder =

            parquet::arrow::async_reader::ParquetRecordBatchStreamBuilder::new_with_options(

                async_reader,

                options,

            )

            .await

            .map_err(|e| e.to_string())?;



        let metadata = builder.metadata().clone();
        if is_none_kms && crate::manager::parquet_file_has_any_encryption(&metadata) {
            return Err(
                "KMS is disabled (kms.provider = 'none') and cannot scan an encrypted Parquet file."
                    .to_string(),
            );
        }



        let file_metadata = metadata.file_metadata();



        let schema_desc = file_metadata.schema_descr();



        let all_columns: Vec<String> = schema_desc

            .columns()

            .iter()

            .map(|c| c.name().to_string())

            .collect();



        // Resolve target unified schema and optional contract tags
        let mut contract_tags_by_col: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let unified_schema = if let Some(ts) = target_schema {
            if let Some(json) = contract_json {
                let validator =
                    crate::linter::validator::Validator::from_json(json).map_err(|e| e.to_string())?;
                for col in validator.contract.columns {
                    if let Some(tags) = col.tags {
                        contract_tags_by_col.insert(col.name, tags);
                    }
                }
            }
            Some(ts)
        } else if let Some(json) = contract_json {
            let validator =
                crate::linter::validator::Validator::from_json(json).map_err(|e| e.to_string())?;
            for col in &validator.contract.columns {
                if let Some(ref tags) = col.tags {
                    contract_tags_by_col.insert(col.name.clone(), tags.clone());
                }
            }
            Some(Arc::new(
                validator.to_arrow_schema().map_err(|e| e.to_string())?,
            ))
        } else {
            None
        };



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
                    return Err(err.to_string());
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
                        format!("Access Denied: Unparseable global row filter '{}'", filter_str)
                    })?;
                let col = pred.column().to_string();
                if !all_columns.contains(&col) {
                    return Err(format!(
                        "Access Denied: Global row filter references missing column '{}'",
                        col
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
                        format!(
                            "Access Denied: Unparseable selective row filter '{}'",
                            filter_str
                        )
                    })?;
                let col = pred.column().to_string();
                if all_columns.contains(&col) {
                    policy_predicates.push(pred);
                    if !hidden_cols.contains(&col) {
                        hidden_cols.push(col);
                    }
                }
            }
        }

        Self::enforce_scan_caller_predicates(
            predicates,
            &metadata,
            &contract_tags_by_col,
            user_ctx,
            &merged_policy,
            assumed_role,
            valid_purpose,
            is_guardrail_only,
        )?;

        let mut combined_predicates = predicates.to_vec();



        combined_predicates.extend(policy_predicates.clone());



        let requested_cols = if let Some(cols) = columns {

            cols

        } else if let Some(us) = &unified_schema {

            us.fields().iter().map(|f| f.name().clone()).collect()

        } else {

            all_columns.clone()

        };

        if active_role_opt.is_none() && !is_guardrail_only {
            let empty_tags = Vec::new();
            let any_policy_enc = requested_cols.iter().any(|col_name| {
                let tags = contract_tags_by_col.get(col_name).unwrap_or(&empty_tags);
                crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                    &merged_policy,
                    col_name,
                    tags,
                )
            });
            if any_policy_enc {
                crate::manager::governance_manager::GovernanceManager::resolve_active_role(
                    user_ctx,
                    &merged_policy,
                    assumed_role,
                    Some(valid_purpose),
                )
                .map_err(|e| e.to_string())?;
            }
        }



        let mut projected_cols = requested_cols.clone();



        for col in &hidden_cols {

            if !projected_cols.contains(col) {

                projected_cols.push(col.clone());

            }

        }



        let _num_rows = file_metadata.num_rows() as usize;



        // 3. Apply projection and pruned row groups



        let file_schema = builder.schema().clone();



        let schema = if let Some(us) = &unified_schema {

            let mut final_fields = Vec::new();



            for col_name in &requested_cols {

                if let Ok(field) = us.field_with_name(col_name) {

                    final_fields.push(field.clone().with_nullable(true));

                } else {

                    if let Some(idx) = file_schema

                        .fields()

                        .iter()

                        .position(|f| f.name() == col_name)

                    {

                        final_fields.push(file_schema.field(idx).clone().with_nullable(true));

                    } else {

                        final_fields.push(arrow::datatypes::Field::new(

                            col_name.clone(),

                            arrow::datatypes::DataType::Null,

                            true,

                        ));

                    }

                }

            }



            Arc::new(arrow::datatypes::Schema::new(final_fields))

        } else {

            let mut final_fields = Vec::new();



            for col_name in &requested_cols {

                if let Some(idx) = file_schema

                    .fields()

                    .iter()

                    .position(|f| f.name() == col_name)

                {

                    final_fields.push(file_schema.field(idx).clone().with_nullable(true));

                } else {

                    final_fields.push(arrow::datatypes::Field::new(

                        col_name.clone(),

                        arrow::datatypes::DataType::Null,

                        true,

                    ));

                }

            }



            Arc::new(arrow::datatypes::Schema::new(final_fields))

        };



        let (tx, rx) = tokio::sync::mpsc::channel::<Result<RecordBatch, ArrowError>>(10);



        let unified_schema_clone = unified_schema.clone();



        let projected_cols_clone = projected_cols.clone();



        let requested_cols_clone = requested_cols.clone();



        let policy_predicates_clone = policy_predicates.clone();



        let gov_clone = self._governance_manager.clone();



        let user_ctx_clone = user_ctx.clone();



        let merged_policy_clone = merged_policy.clone();



        let assumed_role_clone = assumed_role.map(|s| s.to_string());



        let purpose_clone = Some(valid_purpose.to_string());



        let task_schema = schema.clone();



        // Audit Event



        use crate::audit::ring_buffer::{Action, AuditEvent};



        use chrono::Utc;



        let file_signature = if targets.len() == 1 {
            targets[0].clone()
        } else {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(targets.join("\n").as_bytes());
            let digest_hex = hex::encode(hasher.finalize());
            format!(
                "{} (+{} targets; sha256:{})",
                first_target,
                targets.len() - 1,
                &digest_hex[..16]
            )
        };

        let event = AuditEvent {
            timestamp: Utc::now(),

            user_hash: user_hash.to_string(),

            trust_level: user_ctx.trust_level,

            file_signature,

            accessed_columns: Some(projected_cols.clone()),

            business_purpose: valid_purpose.to_string(),

            action: Action::Read,
        };



        self._audit_buffer.push(event);



        let targets_clone = targets.clone();



        let s3_client_clone = self._s3_client.clone();



        let mut first_builder = Some(builder);
        let caller_predicates_for_loop = predicates.to_vec();
        let contract_tags_for_loop = contract_tags_by_col.clone();
        let user_ctx_for_loop = user_ctx.clone();
        let merged_policy_for_loop = merged_policy.clone();
        let assumed_role_for_loop = assumed_role.map(str::to_string);
        let valid_purpose_for_loop = valid_purpose.to_string();

        tokio::spawn(async move {

            use futures::stream::StreamExt;



            // We create a stream of streams to fetch footers concurrently with processing



            #[rustfmt::skip]



            let mut file_streams = futures::stream::iter(targets_clone)



                .map(move |target_file| {



                    let s3_client = s3_client_clone.clone();



                    let decryption_props = decryption_props.clone();



                    let combined_predicates = combined_predicates.clone();



                    let projected_cols = projected_cols.clone();



                    let builder_opt = first_builder.take();
                    let caller_predicates_task = caller_predicates_for_loop.clone();
                    let contract_tags_task = contract_tags_for_loop.clone();
                    let user_ctx_task = user_ctx_for_loop.clone();
                    let merged_policy_task = merged_policy_for_loop.clone();
                    let assumed_role_task = assumed_role_for_loop.clone();
                    let valid_purpose_task = valid_purpose_for_loop.clone();



                    



                    async move {



                        let mut builder = match builder_opt {



                            Some(b) => b,



                            None => {



                                let async_reader = crate::ingestion::s3_client::S3AsyncFileReader::new(



                                    s3_client,



                                    target_file.clone(),



                                    decryption_props.clone(),
                                );

                                let mut options =
                                    parquet::arrow::arrow_reader::ArrowReaderOptions::new();
                                if let Some(props) = decryption_props {
                                    options = options.with_file_decryption_properties(props);
                                }



                                



                                match parquet::arrow::async_reader::ParquetRecordBatchStreamBuilder::new_with_options(



                                    async_reader,



                                    options,



                                ).await {



                                    Ok(b) => b,



                                    Err(e) => return Err(arrow::error::ArrowError::ExternalError(e.to_string().into())),



                                }



                            }



                        };



                        



                        let metadata = builder.metadata().clone();
                        if is_none_kms && crate::manager::parquet_file_has_any_encryption(&metadata) {
                            return Err(arrow::error::ArrowError::ExternalError(
                                "KMS is disabled (kms.provider = 'none') and cannot scan an encrypted Parquet file."
                                    .into(),
                            ));
                        }

                        if let Err(e) = Self::enforce_scan_caller_predicates(
                            &caller_predicates_task,
                            &metadata,
                            &contract_tags_task,
                            &user_ctx_task,
                            &merged_policy_task,
                            assumed_role_task.as_deref(),
                            &valid_purpose_task,
                            is_guardrail_only,
                        ) {
                            return Err(arrow::error::ArrowError::ExternalError(e.into()));
                        }



                        let file_metadata = metadata.file_metadata();



                        let schema_desc = file_metadata.schema_descr();



                        let all_columns: Vec<String> = schema_desc



                            .columns()



                            .iter()



                            .map(|c| c.name().to_string())



                            .collect();



                            



                        let existing_cols: Vec<&str> = projected_cols



                            .iter()



                            .filter(|c| all_columns.contains(*c))



                            .map(|s| s.as_str())



                            .collect();



                        let valid_row_groups = crate::ingestion::s3_client::S3Client::get_pruned_row_groups(



                            &metadata,



                            existing_cols.first().unwrap_or(&""),



                            &combined_predicates,



                        );



                        



                        let mut projected_indices = Vec::new();
                        for col_name in &projected_cols {
                            for idx in crate::manager::parquet_leaf_indices_for_column(
                                builder.parquet_schema(),
                                col_name,
                            ) {
                                if !projected_indices.contains(&idx) {
                                    projected_indices.push(idx);
                                }
                            }
                        }



                        



                        let mask = parquet::arrow::ProjectionMask::leaves(builder.parquet_schema(), projected_indices);



                        builder = builder.with_projection(mask).with_row_groups(valid_row_groups);



                        



                        let stream = match builder.build() {



                            Ok(s) => s,



                            Err(e) => return Err(arrow::error::ArrowError::ExternalError(e.to_string().into())),



                        };



                        



                        let mut physical_encryption_map = std::collections::HashMap::new();



                        let mut column_tags_map = std::collections::HashMap::new();



                        for col_name in &projected_cols {



                            let is_encrypted =
                                crate::manager::is_parquet_column_physically_encrypted(
                                    &metadata, col_name,
                                );



                            physical_encryption_map.insert(col_name.clone(), is_encrypted);







                            let mut tags = contract_tags_task
                                .get(col_name)
                                .cloned()
                                .unwrap_or_default();



                            if let Some(kv_meta) = metadata.file_metadata().key_value_metadata() {



                                let tag_key = format!("holonomy.tags.{}", col_name);



                                for kv in kv_meta {



                                    if kv.key == tag_key && let Some(val) = &kv.value {



                                        for tag in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                            if !tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                                                tags.push(tag.to_string());
                                            }
                                        }



                                    }



                                }



                            }



                            column_tags_map.insert(col_name.clone(), tags);



                        }



                        



                        Ok((stream, physical_encryption_map, column_tags_map))



                    }



                })



                .buffered(2);



            let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(2);



            tokio::spawn(async move {

                while let Some(res) = futures::StreamExt::next(&mut file_streams).await {

                    if stream_tx.send(res).await.is_err() {

                        break;

                    }

                }

            });



            let mut emitted_rows: u64 = 0;

            while let Some(result) = stream_rx.recv().await {
                if let Some(cap) = sampling_cap
                    && emitted_rows >= cap
                {
                    break;
                }

                match result {

                    Ok((mut stream, physical_encryption_map, column_tags_map)) => {

                        while let Some(result) = stream.next().await {
                            if let Some(cap) = sampling_cap
                                && emitted_rows >= cap
                            {
                                break;
                            }

                            match result {

                                Ok(batch) => {

                                    let mut current_batch = batch;



                                    // Apply RLS row filters



                                    let mut filter_failed = false;



                                    for pred in &policy_predicates_clone {

                                        if let Some(col_array) =

                                            current_batch.column_by_name(pred.column())

                                        {

                                            match crate::governance::simd_ops::GovernanceEngine::evaluate_filter(



                                                col_array, pred,



                                            ) {



                                                Ok(mask) => {



                                                    match current_batch



                                                        .columns()



                                                        .iter()



                                                        .map(|arr| arrow::compute::filter(arr.as_ref(), &mask))



                                                        .collect::<Result<Vec<_>, _>>()



                                                    {



                                                        Ok(filtered_arrays) => {



                                                            match RecordBatch::try_new(



                                                                current_batch.schema(),



                                                                filtered_arrays,



                                                            ) {



                                                                Ok(new_batch) => current_batch = new_batch,



                                                                Err(e) => {



                                                                    let _ = tx.send(Err(arrow::error::ArrowError::ComputeError(e.to_string()))).await;



                                                                    filter_failed = true;



                                                                    break;



                                                                }



                                                            }



                                                        }



                                                        Err(e) => {



                                                            let _ = tx



                                                                .send(Err(



                                                                    arrow::error::ArrowError::ComputeError(



                                                                        e.to_string(),



                                                                    ),



                                                                ))



                                                                .await;



                                                            filter_failed = true;



                                                            break;



                                                        }



                                                    }



                                                }



                                                Err(e) => {



                                                    let _ = tx



                                                        .send(Err(arrow::error::ArrowError::ComputeError(



                                                            e.to_string(),



                                                        )))



                                                        .await;



                                                    filter_failed = true;



                                                    break;



                                                }



                                            }

                                        } else {

                                            let _ = tx.send(Err(arrow::error::ArrowError::InvalidArgumentError(format!("Access Denied: Row filter references missing column '{}'", pred.column())))).await;



                                            filter_failed = true;



                                            break;

                                        }

                                    }



                                    if filter_failed {

                                        break;

                                    }



                                    // Drop hidden projections



                                    if projected_cols_clone != requested_cols_clone {

                                        let mut final_arrays = Vec::new();



                                        let mut final_fields = Vec::new();



                                        for (i, field) in

                                            current_batch.schema().fields().iter().enumerate()

                                        {

                                            if requested_cols_clone.contains(field.name()) {

                                                final_arrays.push(current_batch.column(i).clone());



                                                final_fields.push(field.clone());

                                            }

                                        }



                                        match RecordBatch::try_new(

                                            Arc::new(arrow::datatypes::Schema::new(final_fields)),

                                            final_arrays,

                                        ) {

                                            Ok(new_batch) => current_batch = new_batch,



                                            Err(e) => {

                                                let _ = tx

                                                    .send(Err(

                                                        arrow::error::ArrowError::ComputeError(

                                                            e.to_string(),

                                                        ),

                                                    ))

                                                    .await;



                                                break;

                                            }

                                        }

                                    }



                                    let batch = current_batch;



                                    let mut final_arrays: Vec<Arc<dyn arrow::array::Array>> =

                                        Vec::new();



                                    let mut final_fields = Vec::new();



                                    let batch_len = batch.num_rows();



                                    let mut error = None;



                                    for col_name in &requested_cols_clone {

                                        if let Some(idx) = batch

                                            .schema()

                                            .fields()

                                            .iter()

                                            .position(|f| f.name() == col_name)

                                        {

                                            let array = batch.column(idx).clone();



                                            let is_physically_encrypted = physical_encryption_map

                                                .get(col_name)

                                                .copied()

                                                .unwrap_or(false);



                                            let empty_tags = Vec::new();



                                            let tags = column_tags_map

                                                .get(col_name)

                                                .unwrap_or(&empty_tags);



                                            match gov_clone.apply_rls(

                                                array,

                                                &user_ctx_clone,

                                                &merged_policy_clone,

                                                col_name,

                                                assumed_role_clone.as_deref(),

                                                purpose_clone.as_deref(),

                                                fail_closed_mode,

                                                is_physically_encrypted,

                                                tags,

                                            ) {

                                                Ok(rls_array) => {

                                                    final_arrays.push(rls_array);



                                                    final_fields

                                                        .push(batch.schema().field(idx).clone());

                                                }



                                                Err(e) => {

                                                    error = Some(e.to_string());



                                                    break;

                                                }

                                            }

                                        } else {

                                            // Schema Evolution: Pad missing column with Nulls



                                            let dt = if let Some(us) = &unified_schema_clone {

                                                if let Ok(field) = us.field_with_name(col_name) {

                                                    field.data_type().clone()

                                                } else {

                                                    arrow::datatypes::DataType::Null

                                                }

                                            } else {

                                                arrow::datatypes::DataType::Null

                                            };



                                            let null_array =

                                                arrow::array::new_null_array(&dt, batch_len);



                                            final_arrays.push(Arc::new(null_array));



                                            final_fields.push(arrow::datatypes::Field::new(

                                                col_name.clone(),

                                                dt,

                                                true,

                                            ));

                                        }

                                    }



                                    if let Some(e) = error {

                                        let _ = tx

                                            .send(Err(arrow::error::ArrowError::ExternalError(

                                                e.into(),

                                            )))

                                            .await;



                                        break;

                                    }



                                    let schema_to_use = task_schema.clone();



                                    match RecordBatch::try_new(schema_to_use, final_arrays) {

                                        Ok(mut batch) => {
                                            if let Some(cap) = sampling_cap {
                                                let remaining = cap.saturating_sub(emitted_rows) as usize;
                                                if remaining == 0 {
                                                    break;
                                                }
                                                if batch.num_rows() > remaining {
                                                    batch = batch.slice(0, remaining);
                                                }
                                            }
                                            emitted_rows += batch.num_rows() as u64;

                                            if tx.send(Ok(batch)).await.is_err() {

                                                break;

                                            }

                                        }



                                        Err(e) => {

                                            let _ = tx.send(Err(e)).await;



                                            break;

                                        }

                                    }

                                }



                                Err(e) => {

                                    let _ = tx.send(Err(e.into())).await;



                                    break;

                                }

                            }

                        }

                    }



                    Err(e) => {

                        let _ = tx.send(Err(e)).await;



                        break;

                    }

                }

            }

        });



        Ok(Box::new(ScanIterator {
            receiver: rx,
            schema,
        }))
    }

    /// Executes a catalog-planned Merge-on-Read Apache Iceberg table scan across one or more
    /// `IcebergScanTask`s, applying field-ID mapping, positional/DV/equality deletes post-decryption,
    /// RLS row filters, sampling caps, and column masking.
    #[allow(clippy::too_many_arguments)]
    pub async fn scan_iceberg_table(
        &self,
        plan: crate::table::scan_task::IcebergScanPlan,
        purpose: Option<&str>,
        user_ctx: &crate::auth::jwt_validator::UserContext,
        explicit_contract_json: Option<&str>,
        assumed_role: Option<&str>,
        fail_closed_mode: Option<crate::manager::governance_manager::FailClosedMode>,
    ) -> Result<Box<dyn RecordBatchReader + Send>, String> {
        use crate::audit::ring_buffer::{Action, AuditEvent};
        use crate::ingestion::s3_client::{IngestionProvider, Predicate, S3AsyncFileReader, S3Client};
        use crate::manager::governance_manager::GovernanceManager;
        use crate::table::field_mapping::{align_batch_to_table_schema, resolve_field_id_mapping};
        use crate::table::mor_deletes::{filter_batch_mor_deletes, load_mor_delete_state};
        use chrono::Utc;
        use futures::stream::StreamExt;
        use parquet::arrow::ProjectionMask;
        use parquet::arrow::arrow_reader::{ArrowReaderMetadata, ArrowReaderOptions};
        use parquet::arrow::async_reader::ParquetRecordBatchStreamBuilder;

        let user_hash = user_ctx.identity();
        let valid_purpose = match purpose {
            Some(p) if !p.trim().is_empty() => p.trim().to_string(),
            _ => return Err("Missing purpose".to_string()),
        };

        let storage: Arc<dyn IngestionProvider> = if let Some(ref vended) = plan.vended_credentials {
            Arc::new(S3Client::from_vended_credentials(vended))
        } else {
            self._s3_client.clone()
        };

        let mock_endpoint = plan
            .vended_credentials
            .as_ref()
            .map(|v| v.endpoint.as_deref())
            .unwrap_or(self.storage_endpoint.as_deref());
        crate::manager::enforce_mock_read_guard(
            &self._crypto_manager,
            user_ctx,
            &plan.table_location,
            mock_endpoint,
        )?;
        for task in &plan.tasks {
            crate::manager::enforce_mock_read_guard(
                &self._crypto_manager,
                user_ctx,
                &task.data_file_path,
                mock_endpoint,
            )?;
            for df in &task.delete_files {
                crate::manager::enforce_mock_read_guard(
                    &self._crypto_manager,
                    user_ctx,
                    &df.path,
                    mock_endpoint,
                )?;
            }
        }

        let (merged_policy, encryption_mode) = self
            ._policy_manager
            .resolve_table_scoped_policy(&plan.table_location, Some(&plan.table_identifier))
            .map_err(|e| e.to_string())?;

        let is_none_kms = self._crypto_manager.is_none_kms();
        if is_none_kms
            && encryption_mode
                != crate::manager::policy_manager::TableEncryptionMode::GuardrailOnly
        {
            return Err(
                "KMS is disabled (kms.provider = 'none'); scanning Iceberg table requires explicit encryption.mode = 'guardrail_only'."
                    .to_string(),
            );
        }

        let resolved_contract_json = if let Some(canonical) = self
            ._governance_manager
            .resolve_table_contract(&plan.table_identifier, Some(&plan.table_location))
        {
            Some(canonical)
        } else {
            explicit_contract_json.map(str::to_string)
        };

        let mut contract_tags_by_col: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        if let Some(ref json) = resolved_contract_json {
            let validator =
                crate::linter::validator::Validator::from_json(json).map_err(|e| e.to_string())?;
            for col in validator.contract.columns {
                if let Some(tags) = col.tags {
                    contract_tags_by_col.insert(col.name, tags);
                }
            }
        }

        let active_role = GovernanceManager::resolve_active_role(
            user_ctx,
            &merged_policy,
            assumed_role,
            Some(&valid_purpose),
        )
        .map_err(|e| e.to_string())?;

        let role_policy = merged_policy.principals.get(active_role).ok_or_else(|| {
            format!("Access Denied: Role '{}' not found in policy", active_role)
        })?;

        let mut policy_predicates: Vec<Predicate> = Vec::new();
        let mut hidden_rls_cols: Vec<String> = Vec::new();
        let sampling_cap: Option<u64> = role_policy.sampling_cap;

        for filter_str in &role_policy.global_row_filters {
            let pred = Predicate::parse_filter(filter_str).ok_or_else(|| {
                format!(
                    "Access Denied: Unparseable global row filter '{}'",
                    filter_str
                )
            })?;
            let col = pred.column().to_string();
            if plan.table_schema.field_with_name(&col).is_err() {
                return Err(format!(
                    "Access Denied: Global row filter references missing column '{}'",
                    col
                ));
            }
            policy_predicates.push(pred);
            if !hidden_rls_cols.contains(&col) {
                hidden_rls_cols.push(col);
            }
        }

        for filter_str in &role_policy.selective_row_filters {
            let pred = Predicate::parse_filter(filter_str).ok_or_else(|| {
                format!(
                    "Access Denied: Unparseable selective row filter '{}'",
                    filter_str
                )
            })?;
            let col = pred.column().to_string();
            if plan.table_schema.field_with_name(&col).is_ok() {
                policy_predicates.push(pred);
                if !hidden_rls_cols.contains(&col) {
                    hidden_rls_cols.push(col);
                }
            }
        }

        // Pre-flight caller-filter oracle enforcement across plan predicates, caller_filter_columns,
        // and task residuals so empty or manifest-pruned task lists also fail closed synchronously.
        let mut preflight_caller_cols: Vec<String> = Vec::new();
        let mut push_caller_col = |col: &str| {
            if !col.is_empty() && !preflight_caller_cols.iter().any(|c| c == col) {
                preflight_caller_cols.push(col.to_string());
            }
        };
        for pred in &plan.predicates {
            push_caller_col(pred.column());
        }
        for col in &plan.caller_filter_columns {
            push_caller_col(col);
        }
        for task in &plan.tasks {
            for pred in &task.residual_predicates {
                push_caller_col(pred.column());
            }
            if task.residual_predicates.is_empty()
                && let Some(ref rf) = task.residual_filter
                && !rf.trim().is_empty()
            {
                let pred = Predicate::parse_filter(rf).ok_or_else(|| {
                    format!("Unparseable Iceberg task residual_filter '{}'", rf)
                })?;
                push_caller_col(pred.column());
            }
        }
        for col in &preflight_caller_cols {
            if plan.table_schema.field_with_name(col).is_err() {
                return Err(format!(
                    "Requested filter column '{}' does not exist in table schema",
                    col
                ));
            }
            let empty_tags = Vec::new();
            let tags = contract_tags_by_col.get(col).unwrap_or(&empty_tags);
            let is_policy_enc =
                crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                    &merged_policy,
                    col,
                    tags,
                );
            GovernanceManager::ensure_column_filter_allowed(
                user_ctx,
                &merged_policy,
                col,
                assumed_role,
                Some(&valid_purpose),
                is_policy_enc,
                tags,
            )
            .map_err(|e| e.to_string())?;
            if encryption_mode
                == crate::manager::policy_manager::TableEncryptionMode::GuardrailOnly
                && GovernanceManager::is_column_masked_non_plaintext(
                    user_ctx,
                    &merged_policy,
                    col,
                    assumed_role,
                    Some(&valid_purpose),
                    tags,
                )
                .map_err(|e| e.to_string())?
            {
                return Err(format!(
                    "Access Denied: Caller filter on masked column '{}' is forbidden without PLAINTEXT access",
                    col
                ));
            }
        }

        let requested_cols: Vec<String> = if let Some(ref cols) = plan.projected_columns {
            for col in cols {
                if plan.table_schema.field_with_name(col).is_err() {
                    return Err(format!(
                        "Requested column '{}' does not exist in table schema",
                        col
                    ));
                }
            }
            cols.clone()
        } else {
            plan.table_schema
                .fields()
                .iter()
                .map(|f| f.name().clone())
                .collect()
        };

        let output_fields: Vec<arrow::datatypes::Field> = requested_cols
            .iter()
            .filter_map(|col| {
                plan.table_schema
                    .field_with_name(col)
                    .ok()
                    .map(|f| f.clone().with_nullable(true))
            })
            .collect();
        let output_schema = Arc::new(arrow::datatypes::Schema::new_with_metadata(
            output_fields,
            plan.table_schema.metadata().clone(),
        ));

        let decryption_props = if is_none_kms {
            None
        } else {
            Some(
                self._crypto_manager
                    .get_decryption_properties(None, Some(user_hash.to_string()))
                    .map_err(|e| e.to_string())?,
            )
        };

        let combined_predicates = {
            let mut combined = plan.predicates.clone();
            combined.extend(policy_predicates.clone());
            combined
        };
        let caller_plan_predicates = plan.predicates;

        let event = AuditEvent {
            timestamp: Utc::now(),
            user_hash: user_hash.clone(),
            trust_level: user_ctx.trust_level,
            file_signature: format!("iceberg://{} ({})", plan.table_identifier, plan.table_location),
            accessed_columns: Some(requested_cols.clone()),
            business_purpose: valid_purpose.clone(),
            action: Action::Read,
        };
        self._audit_buffer.push(event);

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<RecordBatch, ArrowError>>(10);

        let crypto_manager = self._crypto_manager.clone();
        let gov_manager = self._governance_manager.clone();
        let user_ctx_clone = user_ctx.clone();
        let assumed_role_clone = assumed_role.map(str::to_string);
        let output_schema_clone = output_schema.clone();
        let table_schema = plan.table_schema.clone();
        let tasks = plan.tasks;
        let preflight_caller_cols_clone = preflight_caller_cols.clone();
        let is_guardrail_only_table = encryption_mode
            == crate::manager::policy_manager::TableEncryptionMode::GuardrailOnly;

        tokio::spawn(async move {
            let mut emitted_rows: u64 = 0;

            'task_loop: for task in tasks {
                if let Some(cap) = sampling_cap
                    && emitted_rows >= cap
                {
                    break 'task_loop;
                }

                let mut meta_reader = S3AsyncFileReader::new(
                    storage.clone(),
                    task.data_file_path.clone(),
                    decryption_props.clone(),
                );
                let mut options = ArrowReaderOptions::new();
                if let Some(ref props) = decryption_props {
                    options = options.with_file_decryption_properties(props.clone());
                }

                let reader_metadata =
                    match ArrowReaderMetadata::load_async(&mut meta_reader, options).await {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = tx.send(Err(ArrowError::ExternalError(e.to_string().into()))).await;
                            break 'task_loop;
                        }
                    };

                let parquet_meta = reader_metadata.metadata().clone();
                if is_none_kms {
                    let file_is_encrypted = parquet_meta.row_groups().iter().any(|rg| {
                        rg.columns()
                            .iter()
                            .any(|col| col.crypto_metadata().is_some())
                    });
                    if file_is_encrypted {
                        let _ = tx
                            .send(Err(ArrowError::ExternalError(
                                "KMS is disabled (kms.provider = 'none') and cannot scan an encrypted Iceberg data file."
                                    .into(),
                            )))
                            .await;
                        break 'task_loop;
                    }
                }
                let file_arrow_schema = reader_metadata.schema().clone();
                let mapping = resolve_field_id_mapping(
                    table_schema.as_ref(),
                    &parquet_meta,
                    file_arrow_schema.as_ref(),
                );

                let mor_state = match load_mor_delete_state(
                    &task,
                    table_schema.as_ref(),
                    &storage,
                    &crypto_manager,
                    Some(&user_hash),
                )
                .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        let _ = tx.send(Err(ArrowError::ExternalError(e.to_string().into()))).await;
                        break 'task_loop;
                    }
                };

                let mut task_caller_predicates = caller_plan_predicates.clone();
                for rp in &task.residual_predicates {
                    if table_schema.field_with_name(rp.column()).is_err() {
                        let _ = tx
                            .send(Err(ArrowError::InvalidArgumentError(format!(
                                "Task residual_predicate references missing column '{}'",
                                rp.column()
                            ))))
                            .await;
                        break 'task_loop;
                    }
                    task_caller_predicates.push(rp.clone());
                }

                if task.residual_predicates.is_empty()
                    && let Some(ref rf) = task.residual_filter
                    && !rf.trim().is_empty()
                {
                    let pred = match Predicate::parse_filter(rf) {
                        Some(p) => p,
                        None => {
                            let _ = tx
                                .send(Err(ArrowError::InvalidArgumentError(format!(
                                    "Unparseable Iceberg task residual_filter '{}'",
                                    rf
                                ))))
                                .await;
                            break 'task_loop;
                        }
                    };
                    if table_schema.field_with_name(pred.column()).is_err() {
                        let _ = tx
                            .send(Err(ArrowError::InvalidArgumentError(format!(
                                "Task residual_filter references missing column '{}'",
                                pred.column()
                            ))))
                            .await;
                        break 'task_loop;
                    }
                    task_caller_predicates.push(pred);
                }

                let mut working_cols = requested_cols.clone();
                for col in &hidden_rls_cols {
                    if !working_cols.contains(col) {
                        working_cols.push(col.clone());
                    }
                }
                for col in mor_state.required_equality_column_names() {
                    if !working_cols.contains(&col) {
                        working_cols.push(col);
                    }
                }
                for caller_pred in &task_caller_predicates {
                    let c_col = caller_pred.column().to_string();
                    if !working_cols.contains(&c_col) {
                        working_cols.push(c_col);
                    }
                }

                let mut tag_check_cols = working_cols.clone();
                for col in &preflight_caller_cols_clone {
                    if !tag_check_cols.contains(col) {
                        tag_check_cols.push(col.clone());
                    }
                }

                let working_fields: Vec<arrow::datatypes::Field> = working_cols
                    .iter()
                    .filter_map(|col| table_schema.field_with_name(col).ok().cloned())
                    .collect();
                let working_schema = Arc::new(arrow::datatypes::Schema::new_with_metadata(
                    working_fields,
                    table_schema.metadata().clone(),
                ));

                let physical_encryption_map = mapping.physical_encryption_map();
                let mut column_tags_map: std::collections::HashMap<String, Vec<String>> =
                    std::collections::HashMap::new();
                for col_name in &tag_check_cols {
                    let mut tags = contract_tags_by_col
                        .get(col_name)
                        .cloned()
                        .unwrap_or_default();
                    if let Some(kv_meta) = parquet_meta.file_metadata().key_value_metadata() {
                        let target_tag_key = format!("holonomy.tags.{}", col_name);
                        let phys_tag_key = mapping
                            .entry_by_target_name(col_name)
                            .and_then(|e| e.physical_column_name.as_ref())
                            .map(|phys| format!("holonomy.tags.{}", phys));

                        for kv in kv_meta {
                            let key_matches = kv.key == target_tag_key
                                || phys_tag_key.as_deref() == Some(kv.key.as_str());
                            if key_matches && let Some(val) = &kv.value {
                                for tag in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                    if !tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                                        tags.push(tag.to_string());
                                    }
                                }
                            }
                        }
                    }

                    // Enforce fail-closed DataLeakPrevented across ALL physically present working
                    // columns (including hidden RLS, caller-filter, and equality-delete columns).
                    let physically_present = mapping
                        .entry_by_target_name(col_name)
                        .is_some_and(|e| e.physical_column_index.is_some());
                    if physically_present && working_cols.contains(col_name) {
                        let is_phys_enc =
                            physical_encryption_map.get(col_name).copied().unwrap_or(false);
                        if let Err(e) = GovernanceManager::check_plaintext_leak(
                            &merged_policy,
                            col_name,
                            is_phys_enc,
                            &tags,
                        ) {
                            let _ = tx
                                .send(Err(ArrowError::ExternalError(e.to_string().into())))
                                .await;
                            break 'task_loop;
                        }
                    }

                    column_tags_map.insert(col_name.clone(), tags);
                }

                // Prevent plaintext oracle attacks via caller-supplied row_filter, residual, or
                // catalog-pushed caller_filter_columns against merged contract + Parquet KV tags.
                let mut all_caller_check_cols = preflight_caller_cols_clone.clone();
                for caller_pred in &task_caller_predicates {
                    let c = caller_pred.column().to_string();
                    if !all_caller_check_cols.iter().any(|existing| existing == &c) {
                        all_caller_check_cols.push(c);
                    }
                }
                for col_name in &all_caller_check_cols {
                    let empty_tags = Vec::new();
                    let tags = column_tags_map.get(col_name).unwrap_or(&empty_tags);
                    let is_phys_enc =
                        physical_encryption_map.get(col_name).copied().unwrap_or(false);
                    let is_policy_enc =
                        crate::manager::policy_manager::PolicyManager::is_column_policy_encrypted(
                            &merged_policy,
                            col_name,
                            tags,
                        );
                    if let Err(e) = GovernanceManager::ensure_column_filter_allowed(
                        &user_ctx_clone,
                        &merged_policy,
                        col_name,
                        assumed_role_clone.as_deref(),
                        Some(&valid_purpose),
                        is_phys_enc || is_policy_enc,
                        tags,
                    ) {
                        let _ = tx
                            .send(Err(ArrowError::ExternalError(e.to_string().into())))
                            .await;
                        break 'task_loop;
                    }
                    if is_guardrail_only_table {
                        match GovernanceManager::is_column_masked_non_plaintext(
                            &user_ctx_clone,
                            &merged_policy,
                            col_name,
                            assumed_role_clone.as_deref(),
                            Some(&valid_purpose),
                            tags,
                        ) {
                            Ok(true) => {
                                let _ = tx
                                    .send(Err(ArrowError::ExternalError(
                                        format!(
                                            "Access Denied: Caller filter on masked column '{}' is forbidden without PLAINTEXT access",
                                            col_name
                                        )
                                        .into(),
                                    )))
                                    .await;
                                break 'task_loop;
                            }
                            Ok(false) => {}
                            Err(e) => {
                                let _ = tx
                                    .send(Err(ArrowError::ExternalError(e.to_string().into())))
                                    .await;
                                break 'task_loop;
                            }
                        }
                    }
                }

                let mut projected_leaf_indices = Vec::new();
                let mut projected_phys_names = Vec::new();
                for col_name in &working_cols {
                    if let Some(entry) = mapping.entry_by_target_name(col_name)
                        && let Some(ref phys_name) = entry.physical_column_name
                    {
                        if !projected_phys_names.contains(phys_name) {
                            projected_phys_names.push(phys_name.clone());
                        }
                        for (leaf_idx, col_descr) in
                            reader_metadata.parquet_schema().columns().iter().enumerate()
                        {
                            if col_descr.path().parts().first() == Some(phys_name)
                                && !projected_leaf_indices.contains(&leaf_idx)
                            {
                                projected_leaf_indices.push(leaf_idx);
                            }
                        }
                    }
                }

                let mut task_predicates = combined_predicates.clone();
                task_predicates.extend(task_caller_predicates.clone());

                let physical_predicates: Vec<Predicate> = task_predicates
                    .iter()
                    .filter_map(|pred| {
                        mapping
                            .entry_by_target_name(pred.column())
                            .and_then(|e| e.physical_column_name.clone())
                            .map(|phys_col| pred.with_column(phys_col))
                    })
                    .collect();

                let valid_row_groups = if !physical_predicates.is_empty()
                    && let Some(probe_col) = projected_phys_names
                        .first()
                        .map(String::as_str)
                        .or_else(|| {
                            file_arrow_schema
                                .fields()
                                .first()
                                .map(|f| f.name().as_str())
                        }) {
                    S3Client::get_pruned_row_groups(
                        &parquet_meta,
                        probe_col,
                        &physical_predicates,
                    )
                } else {
                    (0..parquet_meta.num_row_groups()).collect()
                };

                let mut rg_start_offsets = Vec::with_capacity(parquet_meta.num_row_groups());
                let mut running_offset = 0u64;
                for rg in parquet_meta.row_groups() {
                    rg_start_offsets.push(running_offset);
                    running_offset += rg.num_rows() as u64;
                }

                let active_row_filters = task_predicates;

                for rg_idx in valid_row_groups {
                    if let Some(cap) = sampling_cap
                        && emitted_rows >= cap
                    {
                        break 'task_loop;
                    }

                    let rg_reader = S3AsyncFileReader::new(
                        storage.clone(),
                        task.data_file_path.clone(),
                        decryption_props.clone(),
                    );
                    let mask = ProjectionMask::leaves(
                        reader_metadata.parquet_schema(),
                        projected_leaf_indices.clone(),
                    );
                    let mut stream = match ParquetRecordBatchStreamBuilder::new_with_metadata(
                        rg_reader,
                        reader_metadata.clone(),
                    )
                    .with_projection(mask)
                    .with_row_groups(vec![rg_idx])
                    .build()
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = tx
                                .send(Err(ArrowError::ExternalError(e.to_string().into())))
                                .await;
                            break 'task_loop;
                        }
                    };

                    let mut row_pos = rg_start_offsets[rg_idx];

                    while let Some(batch_res) = stream.next().await {
                        let raw_batch = match batch_res {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = tx.send(Err(e.into())).await;
                                break 'task_loop;
                            }
                        };

                        let batch_start_row_pos = row_pos;
                        row_pos += raw_batch.num_rows() as u64;

                        let aligned = match align_batch_to_table_schema(
                            &raw_batch,
                            &working_schema,
                            &mapping,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = tx
                                    .send(Err(ArrowError::ExternalError(e.to_string().into())))
                                    .await;
                                break 'task_loop;
                            }
                        };

                        let mut current_batch = match filter_batch_mor_deletes(
                            &aligned,
                            batch_start_row_pos,
                            &mor_state,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                let _ = tx
                                    .send(Err(ArrowError::ExternalError(e.to_string().into())))
                                    .await;
                                break 'task_loop;
                            }
                        };

                        if current_batch.num_rows() == 0 {
                            continue;
                        }

                        for pred in &active_row_filters {
                            if let Some(col_array) = current_batch.column_by_name(pred.column()) {
                                match crate::governance::simd_ops::GovernanceEngine::evaluate_filter(
                                    col_array, pred,
                                ) {
                                    Ok(row_mask) => {
                                        match arrow::compute::filter_record_batch(
                                            &current_batch,
                                            &row_mask,
                                        ) {
                                            Ok(filtered) => current_batch = filtered,
                                            Err(e) => {
                                                let _ = tx
                                                    .send(Err(ArrowError::ComputeError(
                                                        e.to_string(),
                                                    )))
                                                    .await;
                                                break 'task_loop;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        let _ = tx
                                            .send(Err(ArrowError::ComputeError(e.to_string())))
                                            .await;
                                        break 'task_loop;
                                    }
                                }
                            } else {
                                let _ = tx
                                    .send(Err(ArrowError::ExternalError(
                                        format!(
                                            "Access Denied: Row filter references missing column '{}'",
                                            pred.column()
                                        )
                                        .into(),
                                    )))
                                    .await;
                                break 'task_loop;
                            }
                        }

                        if current_batch.num_rows() == 0 {
                            continue;
                        }

                        if let Some(cap) = sampling_cap {
                            if emitted_rows >= cap {
                                break 'task_loop;
                            }
                            let remaining = (cap - emitted_rows) as usize;
                            if current_batch.num_rows() > remaining {
                                current_batch = current_batch.slice(0, remaining);
                            }
                            emitted_rows += current_batch.num_rows() as u64;
                        }

                        let mut final_arrays: Vec<Arc<dyn arrow::array::Array>> =
                            Vec::with_capacity(requested_cols.len());
                        for col_name in &requested_cols {
                            let col_arr = current_batch
                                .column_by_name(col_name)
                                .cloned()
                                .ok_or_else(|| {
                                    format!(
                                        "Column '{}' missing after table schema alignment",
                                        col_name
                                    )
                                });
                            let col_arr = match col_arr {
                                Ok(arr) => arr,
                                Err(msg) => {
                                    let _ = tx
                                        .send(Err(ArrowError::ExternalError(msg.into())))
                                        .await;
                                    break 'task_loop;
                                }
                            };

                            let physically_present = mapping
                                .entry_by_target_name(col_name)
                                .is_some_and(|e| e.physical_column_index.is_some());

                            if !physically_present {
                                // Synthesized all-null evolved column: contains no physical plaintext values.
                                final_arrays.push(col_arr);
                                continue;
                            }

                            let is_physically_encrypted = physical_encryption_map
                                .get(col_name)
                                .copied()
                                .unwrap_or(false);
                            let empty_tags = Vec::new();
                            let tags = column_tags_map.get(col_name).unwrap_or(&empty_tags);

                            match gov_manager.apply_rls(
                                col_arr,
                                &user_ctx_clone,
                                &merged_policy,
                                col_name,
                                assumed_role_clone.as_deref(),
                                Some(&valid_purpose),
                                fail_closed_mode,
                                is_physically_encrypted,
                                tags,
                            ) {
                                Ok(masked_arr) => final_arrays.push(masked_arr),
                                Err(e) => {
                                    let _ = tx
                                        .send(Err(ArrowError::ExternalError(
                                            e.to_string().into(),
                                        )))
                                        .await;
                                    break 'task_loop;
                                }
                            }
                        }

                        match RecordBatch::try_new(output_schema_clone.clone(), final_arrays) {
                            Ok(final_batch) => {
                                if tx.send(Ok(final_batch)).await.is_err() {
                                    break 'task_loop;
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                break 'task_loop;
                            }
                        }
                    }
                }
            }
        });

        Ok(Box::new(ScanIterator {
            receiver: rx,
            schema: output_schema,
        }))
    }
}

